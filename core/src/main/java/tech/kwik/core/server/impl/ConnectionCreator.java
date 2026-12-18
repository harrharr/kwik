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
import tech.kwik.core.QuicConstants;
import tech.kwik.core.concurrent.DaemonThreadFactory;
import tech.kwik.core.crypto.Aead;
import tech.kwik.core.crypto.ConnectionSecrets;
import tech.kwik.core.crypto.MissingKeysException;
import tech.kwik.core.frame.ConnectionCloseFrame;
import tech.kwik.core.frame.QuicFrame;
import tech.kwik.core.impl.Role;
import tech.kwik.core.impl.Version;
import tech.kwik.core.impl.VersionHolder;
import tech.kwik.core.log.Logger;
import tech.kwik.core.packet.InitialPacket;
import tech.kwik.core.packet.QuicPacket;
import tech.kwik.core.packet.VersionNegotiationPacket;
import tech.kwik.core.packet.ZeroRttPacket;
import tech.kwik.core.server.ServerConnectionConfig;
import tech.kwik.core.server.ServerConnectionFactory;
import tech.kwik.core.util.Bytes;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.*;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.Collectors;

import static tech.kwik.core.common.EncryptionLevel.Initial;

public class ConnectionCreator {

    private final List<Integer> supportedVersionIds;
    private final ServerConnectionRegistryImpl connectionRegistry;
    private final ServerConnectionFactory serverConnectionFactory;
    private final List<QuicConnection.QuicVersion> supportedVersions;
    private final DatagramSocket serverSocket;
    private final Logger log;
    private final ExecutorService executorService;
    private final RetryTokenManager retryTokenManager;

    private final Context context;

    private volatile boolean acceptingNewConnections;
    private final ReentrantLock connectionCreationLock = new ReentrantLock();

    public ConnectionCreator(ServerConnectionRegistryImpl connectionRegistry, ServerConnectionConfig configuration, ServerConnectionFactory serverConnectionFactory, List<QuicConnection.QuicVersion> supportedVersions, DatagramSocket serverSocket, Logger log) {
        this(connectionRegistry, configuration, serverConnectionFactory, supportedVersions, serverSocket, log,
                Executors.newSingleThreadExecutor(new DaemonThreadFactory("connection-creator")),
                createSharedContext()
        );
    }

    ConnectionCreator(ServerConnectionRegistryImpl connectionRegistry, ServerConnectionConfig configuration, ServerConnectionFactory serverConnectionFactory, List<QuicConnection.QuicVersion> supportedVersions, DatagramSocket serverSocket, Logger log, ExecutorService executorService, Context context) {
        this.connectionRegistry = connectionRegistry;
        this.serverConnectionFactory = serverConnectionFactory;
        this.supportedVersions = supportedVersions;
        this.serverSocket = serverSocket;
        this.log = log;
        this.executorService = executorService;
        this.context = context;

        supportedVersionIds = supportedVersions.stream()
                .map(Version::of)
                .map(Version::getId)
                .collect(Collectors.toList());

        retryTokenManager = configuration.retryRequired() == ServerConnectionConfig.RetryRequired.Always?
                new RetryTokenManager(configuration.connectionIdLength()): null;
    }

    public void processLongHeaderPacket(InetSocketAddress clientAddress, ByteBuffer data) {
        try {
            executorService.submit(new PacketData(clientAddress, data));
        }
        catch (RejectedExecutionException e) {
            log.warn("Discarding packet from " + clientAddress + " because connection creation is overloaded");
        }
    }

    public void startAcceptingNewConnections() {
        acceptingNewConnections = true;
    }

    public void stopAcceptingNewConnections() {
        acceptingNewConnections = false;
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
                if (acceptingNewConnections) {
                    ServerConnectionProxy newConnection = createNewConnection(version, clientAddress, dcid, scid);
                    newConnection.parsePackets(0, Instant.now(), data, clientAddress);
                }
                else if (data.limit() >= 1200) {
                    log.warn("Server not accepting new connections");
                    respondToConnectionRefused(version, dcid, scid, clientAddress);
                }
                else {
                    // https://www.rfc-editor.org/rfc/rfc9000.html#section-14.1
                    // "A server MUST discard an Initial packet that is carried in a UDP datagram with a payload that is
                    //  smaller than the smallest allowed maximum datagram size of 1200 bytes."
                    log.warn("Discarding initial packet smaller than minimum size (server not accepting new connections)");
                }
            }
            else if (ZeroRttPacket.isZeroRTT(flags, version)) {
                // While this packet was queued, the connection might have been created by an initial packet queued
                // before it (i.e. when the 0-RTT packet was received right after the initial packet).
                connectionRegistry.isExistingConnection(clientAddress, dcid).ifPresentOrElse(
                        connection -> connection.parsePackets(0, Instant.now(), data, clientAddress),
                        () -> log.warn("Discarding 0-RTT packet for non-existent connection " + Bytes.bytesToHex(dcid)));
            }
            else {
                log.warn("Discarding packet for non-existent connection " + Bytes.bytesToHex(dcid));
            }
        }
        else {
            handleUnsupportedVersion(clientAddress, data, dcid, scid);
        }
    }

    private ServerConnectionProxy createNewConnection(int version, InetSocketAddress clientAddress, byte[] dcid, byte[] scid) {
        connectionCreationLock.lock();
        try {
            Optional<ServerConnectionProxy> existingConnection = connectionRegistry.isExistingConnection(clientAddress, dcid);
            if (! existingConnection.isPresent()) {
                return createAndRegisterConnectionCandidate(version, clientAddress, scid, dcid);
            }
            else {
                return existingConnection.get();
            }
        }
        finally {
            connectionCreationLock.unlock();
        }
    }

    private ServerConnectionProxy createAndRegisterConnectionCandidate(int versionValue, InetSocketAddress clientAddress, byte[] scid, byte[] originalDcid) {
        Version version = Version.parse(versionValue);
        ServerConnectionProxy connectionCandidate = new ServerConnectionCandidate(context, version, clientAddress, scid, originalDcid,
                serverConnectionFactory, connectionRegistry, retryTokenManager, this::sendPacket, log);
        // Register new connection now with the original connection id, as retransmitted initial packets with the
        // same original dcid might be received (for example when the server response does not reach the client).
        // Such packets must _not_ lead to new connection candidate. Moreover, if it is an initial packet, it must be
        // passed to the connection, because (if valid) it will change the anti-amplification limit.
        connectionRegistry.registerConnection(new InitialPacketFilterProxy(connectionCandidate, version, log), originalDcid);

        return connectionCandidate;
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
        Version version = Version.parse(rawVersion);
        QuicFrame connectionClosed = new ConnectionCloseFrame(version, QuicConstants.TransportErrorCode.CONNECTION_REFUSED.value);
        InitialPacket connectionRefusedResponse = new InitialPacket(version, dcid, scid, null, connectionClosed);
        connectionRefusedResponse.setPacketNumber(0);

        ConnectionSecrets connectionSecrets = new ConnectionSecrets(VersionHolder.with(version), Role.Server, null, log);
        connectionSecrets.computeInitialKeys(dcid);
        try {
            sendPacket(clientAddress, connectionRefusedResponse, connectionSecrets.getOwnAead(Initial));
        }
        catch (MissingKeysException e) {
            // Impossible, as we just computed the keys
        }
    }

    /**
     *
     * Send packet to client when the intent is not to establish a new connection.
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

    private static Context createSharedContext() {
        int maxSharedExecutorThreads = 10;
        ExecutorService sharedExecutor = new ThreadPoolExecutor(1, maxSharedExecutorThreads, 60L, TimeUnit.SECONDS,
                new LinkedBlockingQueue<Runnable>(), new DaemonThreadFactory("server connector shared executor"),
                new ThreadPoolExecutor.DiscardPolicy());
        ScheduledThreadPoolExecutor sharedScheduledExecutor = new ScheduledThreadPoolExecutor(1);
        sharedScheduledExecutor.setRejectedExecutionHandler(new ThreadPoolExecutor.DiscardPolicy());
        return new ServerConnectorContext(sharedExecutor, sharedScheduledExecutor);
    }
    
    public void shutdown() {
        executorService.shutdownNow();
        try {
            executorService.awaitTermination(50, TimeUnit.MILLISECONDS);
        }
        catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        context.getSharedServerExecutor().shutdown();
        context.getSharedScheduledExecutor().shutdown();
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

    private static class ServerConnectorContext implements Context {

        private final ExecutorService sharedExecutor;
        private final ScheduledExecutorService sharedScheduledExecutor;

        ServerConnectorContext(ExecutorService sharedExecutor, ScheduledExecutorService sharedScheduledExecutor) {
            this.sharedExecutor = sharedExecutor;
            this.sharedScheduledExecutor = sharedScheduledExecutor;
        }

        @Override
        public ExecutorService getSharedServerExecutor() {
            return sharedExecutor;
        }

        @Override
        public ScheduledExecutorService getSharedScheduledExecutor() {
            return sharedScheduledExecutor;
        }
    }


}