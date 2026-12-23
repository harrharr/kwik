/*
 * Copyright © 2026 Peter Doornbosch
 *
 * This file is part of Kwik, an implementation of the QUIC protocol in Java.
 *
 * Kwik is free software: you can redistribute it and/or modify it under
 * the terms of the GNU Lesser General Public License as published by the
 * Free Software Foundation, either version 3 of the License, or (at your option)
 * any later version.
 *
 * Kwik is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public License for
 * more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */
package tech.kwik.core.server.impl;

import tech.kwik.core.QuicConnection;
import tech.kwik.core.concurrent.DaemonThreadFactory;
import tech.kwik.core.crypto.Aead;
import tech.kwik.core.crypto.ConnectionSecrets;
import tech.kwik.core.crypto.MissingKeysException;
import tech.kwik.core.frame.ConnectionCloseFrame;
import tech.kwik.core.frame.CryptoFrame;
import tech.kwik.core.frame.Padding;
import tech.kwik.core.frame.PingFrame;
import tech.kwik.core.frame.QuicFrame;
import tech.kwik.core.generic.InvalidIntegerEncodingException;
import tech.kwik.core.generic.VariableLengthInteger;
import tech.kwik.core.impl.*;
import tech.kwik.core.log.Logger;
import tech.kwik.core.log.NullLogger;
import tech.kwik.core.packet.*;
import tech.kwik.core.server.ServerConnectionConfig;
import tech.kwik.core.server.ServerConnectionFactory;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.Collectors;

import static tech.kwik.core.QuicConstants.TransportErrorCode.CONNECTION_REFUSED;
import static tech.kwik.core.QuicConstants.TransportErrorCode.INVALID_TOKEN;
import static tech.kwik.core.common.EncryptionLevel.Initial;

/**
 * Handles long header packets that do not belong to an existing connection and creates new server connections for
 * valid initial packets.
 * <p>
 * The server connector hands every long header packet with an unknown destination connection ID to this class. Each
 * packet is queued and processed on a single dedicated thread, so the expensive work (decrypting and validating initial
 * packets, creating connections) does not block the server's receive loop. The queue has a limited capacity: when it
 * is full, newly received packets are dropped, which is no different from packet loss in the network.
 * <p>
 * For each packet, it does one of the following:
 * <ul>
 *     <li>For an unsupported version, it sends a Version Negotiation packet, if the datagram is large enough.</li>
 *     <li>An initial packet in a datagram smaller than 1200 bytes is dropped.</li>
 *     <li>For a valid initial packet, it creates a new connection, registers it with the connection registry (with
 *     both the server-generated connection ID and the client's original destination connection ID) and passes the
 *     datagram to the new connection for processing.</li>
 *     <li>When retry is required, it first checks the retry token of the initial packet: it sends a Retry packet when
 *     the packet has no token, and an Initial packet with an INVALID_TOKEN error when the token is invalid. No state
 *     is kept for this, as retry tokens are self-contained.</li>
 *     <li>When the server is not accepting new connections, it sends an Initial packet with a CONNECTION_REFUSED
 *     error.</li>
 *     <li>When the maximum number of connections is reached, it sends an Initial packet with a CONNECTION_REFUSED
 *     error, unless the packet belongs to a connection that was created after the packet was queued.</li>
 *     <li>A 0-RTT packet is passed to its connection when that connection was created after the packet was queued;
 *     otherwise, and for any other packet, the packet is dropped.</li>
 * </ul>
 * The INVALID_TOKEN and CONNECTION_REFUSED responses are only sent in reply to initial packets that are valid, so
 * invalid packets do not trigger them.
 */
public class ConnectionCreator {

    public static final int DEFAULT_QUEUE_CAPACITY = 256;  // * 1500 => 384 KB of datagrams waiting to be processed
    public static final int DEFAULT_MAX_CONNECTIONS = 1_000;

    private final List<Integer> supportedVersionIds;
    private final ServerConnectionRegistryImpl connectionRegistry;
    private final ServerConnectionFactory serverConnectionFactory;
    private final List<QuicConnection.QuicVersion> supportedVersions;
    private final DatagramSocket serverSocket;
    private final Logger log;
    private final ThreadPoolExecutor executorService;
    private final AtomicInteger droppedPacketsCounter = new AtomicInteger();
    private final RetryTokenManager retryTokenManager;
    private final ReentrantLock connectionCreationLock = new ReentrantLock();
    private final int maxConnections;
    // Only incremented by the (single) connection creator thread, so checking the limit and incrementing need no lock.
    private final AtomicInteger connectionCount = new AtomicInteger();
    private final AtomicInteger refusedConnectionsCounter = new AtomicInteger();
    private volatile boolean acceptingNewConnections;

    /**
     * @param queueCapacity  the maximum number of received packets waiting to be processed; when the queue is full,
     *                       newly received packets are dropped
     * @param maxConnections  the maximum number of connections; when reached, new connections are refused
     */
    public ConnectionCreator(ServerConnectionRegistryImpl connectionRegistry, ServerConnectionConfig configuration, ServerConnectionFactory serverConnectionFactory, List<QuicConnection.QuicVersion> supportedVersions, DatagramSocket serverSocket, int queueCapacity, int maxConnections, Logger log) {
        this(connectionRegistry, configuration, serverConnectionFactory, supportedVersions, serverSocket, maxConnections, log,
                createExecutor(queueCapacity));
    }

    ConnectionCreator(ServerConnectionRegistryImpl connectionRegistry, ServerConnectionConfig configuration, ServerConnectionFactory serverConnectionFactory, List<QuicConnection.QuicVersion> supportedVersions, DatagramSocket serverSocket, int maxConnections, Logger log, ThreadPoolExecutor executorService) {
        this.connectionRegistry = connectionRegistry;
        this.serverConnectionFactory = serverConnectionFactory;
        this.supportedVersions = supportedVersions;
        this.serverSocket = serverSocket;
        this.maxConnections = maxConnections;
        this.log = log;
        this.executorService = executorService;

        supportedVersionIds = supportedVersions.stream()
                .map(Version::of)
                .map(Version::getId)
                .collect(Collectors.toList());

        retryTokenManager = configuration.retryRequired() == ServerConnectionConfig.RetryRequired.Always?
                new RetryTokenManager(configuration.connectionIdLength()): null;
    }

    /**
     * Creates an executor with a single thread and a queue with the given capacity. When the queue is full, the executor
     * rejects new tasks.
     */
    private static ThreadPoolExecutor createExecutor(int queueCapacity) {
        return new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS, new LinkedBlockingQueue<>(queueCapacity),
                new DaemonThreadFactory("connection-creator"));
    }

    public void processLongHeaderPacket(InetSocketAddress clientAddress, ByteBuffer data) {
        try {
            executorService.execute(new PacketData(clientAddress, data));
        }
        catch (RejectedExecutionException e) {
            droppedPacketsCounter.incrementAndGet();
            log.debug("Discarding packet from because connection creation is overloaded");
        }
    }

    /**
     * @return the number of received packets that were dropped because the queue was full
     */
    public int getDroppedPacketsCount() {
        return droppedPacketsCounter.get();
    }

    /**
     * @return the number of received packets waiting to be processed
     */
    public int getQueueSize() {
        return executorService.getQueue().size();
    }

    /**
     * @return the number of connections created by this connection creator that have not yet been closed
     */
    public int getConnectionCount() {
        return connectionCount.get();
    }

    /**
     * @return the number of new connections that were refused (with a CONNECTION_REFUSED error) because the maximum
     * number of connections was reached; refusals while the server is not accepting new connections are not counted
     */
    public int getRefusedConnectionsCount() {
        return refusedConnectionsCounter.get();
    }

    /**
     * Must be called (exactly once) for each connection created by this connection creator, when it is closed.
     */
    public void connectionClosed() {
        connectionCount.decrementAndGet();
    }

    public void startAcceptingNewConnections() {
        acceptingNewConnections = true;
    }

    public void stopAcceptingNewConnections() {
        connectionCreationLock.lock();
        try {
            acceptingNewConnections = false;
        }
        finally {
            connectionCreationLock.unlock();
        }
    }

    private void processLongHeaderPacket(PacketData packetData) {
        ByteBuffer data = packetData.data;
        InetSocketAddress clientAddress = packetData.clientAddress;

        // Extract version and connection ids from the packet
        data.mark();
        int flags = data.get();
        int version = data.getInt();
        int dcidLength = data.get() & 0xff;
        byte[] dcid = new byte[dcidLength];
        data.get(dcid);
        int scidLength = data.get() & 0xff;
        byte[] scid = new byte[scidLength];
        data.get(scid);
        data.reset();

        if (supportedVersionIds.contains(version)) {
            if (InitialPacket.isInitial(flags, version)) {
                if (data.limit() < 1200) {
                    // https://www.rfc-editor.org/rfc/rfc9000.html#section-14.1
                    // "A server MUST discard an Initial packet that is carried in a UDP datagram with a payload that is
                    //  smaller than the smallest allowed maximum datagram size of 1200 bytes."
                    log.debug("Discarding initial packet smaller than minimum size");
                    return;
                }

                if (acceptingNewConnections) {
                    checkRetryToken(Version.parse(version), clientAddress, data, dcid, scid).ifPresent(tokenCheck -> {
                        InitialPacket initialPacket = parseAndValidateInitialPacket(data, dcid);
                        if (initialPacket != null) {
                            createNewConnectionWith(initialPacket, clientAddress, tokenCheck.validatedOriginalDcid, data);
                        }
                        else {
                            log.debug("Dropping invalid initial packet");
                        }
                    });
                }
                else {
                    log.debug("Server not accepting new connections");
                    if (parseAndValidateInitialPacket(data, dcid) != null) {
                        respondToConnectionRefused(version, dcid, scid, clientAddress);
                    }
                }
            }
            else if (ZeroRttPacket.isZeroRTT(flags, version)) {
                // While this packet was queued, the connection might have been created by an initial packet queued
                // before it (i.e. when the 0-RTT packet was received right after the initial packet).
                connectionRegistry.isExistingConnection(clientAddress, dcid).ifPresentOrElse(
                        connection -> connection.parsePackets(0, Instant.now(), data, clientAddress),
                        () -> log.debug("Discarding 0-RTT packet for non-existent connection", dcid));
            }
            else {
                log.debug("Discarding packet for non-existent connection", dcid);
            }
        }
        else {
            handleUnsupportedVersion(clientAddress, data, dcid, scid);
        }
    }

    /**
     * Create a new connection with the given initial packet as first initial packet.
     *
     * @param initialPacket  the initial packet that triggers this
     * @param clientAddress  the addres from which the initial packet was sent
     * @param validatedOriginalDcid  the original dcid in case this packet is the follow-up of a retry
     * @param data  the data of the datagram from which the first initial packet is extracted, but that may contain
     *              more (coalesced) packets; the position it just after the first initial packet.
     * @return
     */
    private void createNewConnectionWith(InitialPacket initialPacket, InetSocketAddress clientAddress,
                                                          byte[] validatedOriginalDcid, ByteBuffer data) {
        PacketMetaData metaData = new PacketMetaData(Instant.now(), clientAddress, 0, data.limit());

        connectionCreationLock.lock();
        try {
            Optional<ServerConnectionProxy> existingConnection = connectionRegistry.isExistingConnection(clientAddress, initialPacket.getDestinationConnectionId());
            if (! existingConnection.isPresent()) {
                if (acceptingNewConnections) {
                    // Checked only after looking up an existing connection, as packets for a connection that was
                    // created after the packet was queued must not be refused.
                    if (connectionCount.get() < maxConnections) {
                        createAndRegisterConnectionWith(initialPacket, clientAddress, validatedOriginalDcid, data, metaData);
                    }
                    else {
                        log.debug("Refusing new connection: maximum number of connections reached");
                        refusedConnectionsCounter.incrementAndGet();
                        respondToConnectionRefused(initialPacket.getVersion().getId(), initialPacket.getDestinationConnectionId(),
                                initialPacket.getSourceConnectionId(), clientAddress);
                    }
                }
            }
            else {
                data.rewind();  // Must process the whole datagram (from the beginning), as the parsed initial packet is not used here.
                existingConnection.get().parsePackets(0, Instant.now(), data, clientAddress);
            }
        }
        finally {
            connectionCreationLock.unlock();
        }
    }

    /**
     * Creates and register a new connection and passed it the given initial packet to process.
     * @param initialPacket
     * @param clientAddress
     * @param validatedOriginalDcid
     * @param datagramData
     * @param metaData
     * @return
     */
    private ServerConnectionProxy createAndRegisterConnectionWith(InitialPacket initialPacket, InetSocketAddress clientAddress, byte[] validatedOriginalDcid, ByteBuffer datagramData, PacketMetaData metaData) {
        Version quicVersion = initialPacket.getVersion();
        byte[] scid = initialPacket.getSourceConnectionId();
        byte[] dcid = initialPacket.getDestinationConnectionId();
        // When the client has sent a (valid) retry token, the original destination connection ID is the one from the token.
        byte[] originalDcid = validatedOriginalDcid != null? validatedOriginalDcid: initialPacket.getDestinationConnectionId();
        byte[] retryScid = validatedOriginalDcid != null? dcid: null;

        ServerConnectionImpl connection = serverConnectionFactory.createNewConnection(quicVersion, clientAddress, scid, originalDcid, retryScid, null);

        // Pass the initial packet for processing, so it is processed on the server thread (enabling thread confinement concurrency strategy)
        List<InitialPacket> bufferedInitialPackets = List.of(initialPacket);
        ServerConnectionProxy connectionThread = serverConnectionFactory.createServerConnectionProxy(connection, bufferedInitialPackets, datagramData, metaData);
        connection.increaseAntiAmplificationLimit(datagramData.limit());

        // Register new connection with the new connection ID (the one generated by the server)
        connectionRegistry.registerConnection(connectionThread, connection.getInitialConnectionId());
        // Register connection with original destination connection ID, but allow this path only for initial packets
        InitialPacketFilterProxy filter = new InitialPacketFilterProxy(connectionThread, quicVersion, log);
        connectionRegistry.registerConnection(filter, dcid);
        connectionCount.incrementAndGet();

        return connectionThread;
    }

    /**
     * Checks the retry token of the given initial packet, if retry is required. When the packet does not contain a valid
     * retry token, a Retry packet or an INVALID_TOKEN error is sent (or the packet is dropped).
     * Note that the retry token is part of the (unprotected) initial packet header, so the packet does not need to be
     * decrypted to determine it.
     * @return the result of the check when processing of the packet can continue, or empty if the packet does not
     * contain a valid token (and thus has been handled already)
     */
    private Optional<RetryTokenCheck> checkRetryToken(Version version, InetSocketAddress clientAddress, ByteBuffer data, byte[] dcid, byte[] scid) {
        if (retryTokenManager == null) {
            return Optional.of(RetryTokenCheck.NOT_REQUIRED);
        }

        Optional<byte[]> token = extractToken(data, dcid.length, scid.length);
        if (token.isEmpty()) {
            log.debug("Discarding initial packet with invalid token field");
            return Optional.empty();
        }
        if (token.get().length == 0) {
            log.received(Instant.now(), 0, Initial, dcid, scid);
            sendRetry(version, clientAddress, dcid, scid);
            return Optional.empty();
        }
        // As this server never sends NEW_TOKEN frames, any token must be a retry token.
        Optional<byte[]> originalDcid = retryTokenManager.validateToken(token.get(), clientAddress, dcid);
        if (originalDcid.isEmpty()) {
            log.debug("Dropped initial packet with invalid token (no connection created)");
            // https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.2
            // "If a server receives a client Initial that contains an invalid Retry token but is otherwise valid,
            //  it knows the client will not accept another Retry token. (...) Instead, the server SHOULD immediately
            //  close (Section 10.2) the connection with an INVALID_TOKEN error. "
            ByteBuffer buffer = data.duplicate();
            if (parseAndValidateInitialPacket(buffer, dcid) != null) {
                sendInitialWithConnectionClose(version, dcid, scid, clientAddress, INVALID_TOKEN.value);
            }
        }
        return originalDcid.map(RetryTokenCheck::new);
    }

    /**
     * Extracts the token from the header of an initial packet.
     * @return the token (an empty array when the packet has no token), or empty if the token field is invalid
     */
    private static Optional<byte[]> extractToken(ByteBuffer data, int dcidLength, int scidLength) {
        ByteBuffer buffer = data.duplicate();
        try {
            buffer.position(data.position() + 1 + 4 + 1 + dcidLength + 1 + scidLength);
            long tokenLength = VariableLengthInteger.parseLong(buffer);
            if (tokenLength > buffer.remaining()) {
                return Optional.empty();
            }
            byte[] token = new byte[(int) tokenLength];
            buffer.get(token);
            return Optional.of(token);
        }
        catch (InvalidIntegerEncodingException | IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private void sendRetry(Version version, InetSocketAddress clientAddress, byte[] dcid, byte[] scid) {
        byte[] retryScid = retryTokenManager.generateRetrySourceConnectionId();
        byte[] token = retryTokenManager.createToken(clientAddress, dcid, retryScid);
        // As the token is self-contained, there is no need to keep any state. A repeated initial packet (e.g. because
        // the Retry was lost) will lead to a new Retry packet; this is no problem, because each token is valid and the
        // client will only accept one Retry packet.
        sendPacket(clientAddress, new RetryPacket(version, retryScid, scid, dcid, token), null);
    }

    private void handleUnsupportedVersion(InetSocketAddress clientAddress, ByteBuffer data, byte[] dcid, byte[] scid) {
        // https://www.rfc-editor.org/rfc/rfc9000.html#section-5.2.2
        // "If a server receives a packet that indicates an unsupported version and if the packet is large enough to
        //  initiate a new connection for any supported version, the server SHOULD send a Version Negotiation packet"
        // https://www.rfc-editor.org/rfc/rfc9000.html#section-14.1
        // "A server MUST discard an Initial packet that is carried in a UDP datagram with a payload that is smaller
        //  than the smallest allowed maximum datagram size of 1200 bytes. "
        if (data.limit() >= 1200) {
            log.received(Instant.now(), 0, null, dcid, scid);
            // https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.1
            // "The server MUST include the value from the Source Connection ID field of the packet it receives in the
            //  Destination Connection ID field. The value for Source Connection ID MUST be copied from the Destination
            //  Connection ID of the received packet, ..."
            List<Version> versions = supportedVersions.stream().map(Version::of).collect(Collectors.toList());
            VersionNegotiationPacket versionNegotiationPacket = new VersionNegotiationPacket(versions, dcid, scid);
            sendPacket(clientAddress, versionNegotiationPacket, null);
        }
    }

    private void respondToConnectionRefused(int rawVersion, byte[] dcid, byte[] scid, InetSocketAddress clientAddress) {
        // https://www.rfc-editor.org/rfc/rfc9000.html#section-5.2.2
        // "If a server refuses to accept a new connection, it SHOULD send an Initial packet containing a
        //  CONNECTION_CLOSE frame with error code CONNECTION_REFUSED."
        sendInitialWithConnectionClose(Version.parse(rawVersion), dcid, scid, clientAddress, CONNECTION_REFUSED.value);
    }

    private void sendInitialWithConnectionClose(Version version, byte[] dcid, byte[] scid, InetSocketAddress clientAddress, int errorCode) {
        QuicFrame connectionClose = new ConnectionCloseFrame(version, errorCode);
        InitialPacket closePacket = new InitialPacket(version, dcid, scid, null, connectionClose);
        closePacket.setPacketNumber(0);

        ConnectionSecrets connectionSecrets = new ConnectionSecrets(VersionHolder.with(version), Role.Server, null, log);
        connectionSecrets.computeInitialKeys(dcid);
        try {
            sendPacket(clientAddress, closePacket, connectionSecrets.getOwnAead(Initial));
        }
        catch (MissingKeysException e) {
            // Impossible, as we just computed the keys
        }
    }

    /**
     * Send packet to client. Used for situations when the intent is not to establish a new connection.
     * @param clientAddress
     * @param packet
     * @param aead
     */
    private void sendPacket(InetSocketAddress clientAddress, QuicPacket packet, Aead aead) {
        byte[] packetBytes = packet.generatePacketBytes(aead);
        DatagramPacket datagram = new DatagramPacket(packetBytes, packetBytes.length, clientAddress.getAddress(), clientAddress.getPort());
        try {
            serverSocket.send(datagram);
            log.sent(Instant.now(), packet);
        }
        catch (IOException e) {
            log.error("Sending " + packet + " failed", e);
        }
    }

    /**
     * Parses the very first packet from the given data buffer as an initial packet. Returns the packet (only) when it
     * is a valid initial.
     * Rewinds the buffer before parsing!
     * @param data  the data buffer to read the packet from; it's current position is ignore, the packet is read from
     *              the start of the buffer; when parsing is succesful the position is just after the parsed packet.
     * @param dcid
     * @return  the parsed initial packet or null if there is none (or it is not valid)
     */
    static InitialPacket parseAndValidateInitialPacket(ByteBuffer data, byte[] dcid) {
        try {
            InitialPacket initialPacket = parseInitialPacket(data, dcid);
            List<QuicFrame> frames = initialPacket.getFrames();
            // According to https://www.rfc-editor.org/rfc/rfc9000.html#section-12.4, initial packets may contain: PADDING,
            // PING, ACK, CRYPTO, CONNECTION_CLOSE. However, in the first flight, ACK and CONNECTION_CLOSE do not make sense.
            boolean acceptableFrames = (frames.stream().allMatch(f -> f instanceof CryptoFrame || f instanceof PingFrame || f instanceof Padding));
            if (acceptableFrames) {
                return initialPacket;
            }
            else {
                return null;
            }
        }
        catch (TransportError | DecryptionException | InvalidPacketException e) {
            return null;
        }
    }

    static InitialPacket parseInitialPacket(ByteBuffer data, byte[] dcid) throws TransportError, DecryptionException, InvalidPacketException {
        data.mark();
        int flags = data.get();
        int packetVersion = data.getInt();
        data.reset();
        assert InitialPacket.isInitial(flags, packetVersion);

        Version version = Version.parse(packetVersion);
        InitialPacket packet = new InitialPacket(version);
        ConnectionSecrets connectionSecrets = new ConnectionSecrets(new VersionHolder(version), Role.Server, null, new NullLogger());
        connectionSecrets.computeInitialKeys(dcid);
        try {
            Aead aead = connectionSecrets.getPeerAead(packet.getEncryptionLevel());
            packet.parse(data, aead, 0, new NullLogger(), 0);
            return packet;
        }
        catch (MissingKeysException e) {
            // Impossible, as initial keys have just been computed.
            throw new RuntimeException(e);
        }
    }

    public void shutdown() {
        executorService.shutdownNow();
        try {
            executorService.awaitTermination(50, TimeUnit.MILLISECONDS);
        }
        catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * @return the retry token manager when retry is required, null otherwise
     */
    RetryTokenManager getRetryTokenManager() {
        return retryTokenManager;
    }

    private class PacketData implements Runnable {
        private final InetSocketAddress clientAddress;
        private final ByteBuffer data;

        public PacketData(InetSocketAddress clientAddress, ByteBuffer data) {
            this.clientAddress = clientAddress;
            this.data = data;
        }

        @Override
        public void run() {
            try {
                processLongHeaderPacket(this);
            }
            catch (Exception e) {
                // Must be caught here, otherwise the executor would silently swallow it
                log.error("Uncaught exception in connection creator", e);
            }
        }
    }

    private static class RetryTokenCheck {
        static final RetryTokenCheck NOT_REQUIRED = new RetryTokenCheck(null);

        // The original destination connection ID from a validated retry token, null when retry is not required.
        final byte[] validatedOriginalDcid;

        RetryTokenCheck(byte[] validatedOriginalDcid) {
            this.validatedOriginalDcid = validatedOriginalDcid;
        }
    }
}
