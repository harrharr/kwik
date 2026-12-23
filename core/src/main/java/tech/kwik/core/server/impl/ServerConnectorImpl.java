/*
 * Copyright © 2020, 2021, 2022, 2023, 2024, 2025, 2026 Peter Doornbosch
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

import tech.kwik.agent15.TlsConstants;
import tech.kwik.agent15.engine.KeyExchangeFactory;
import tech.kwik.agent15.engine.TlsServerEngineFactory;
import tech.kwik.core.QuicConnection;
import tech.kwik.core.impl.QuicConnectionImpl;
import tech.kwik.core.impl.Version;
import tech.kwik.core.log.Logger;
import tech.kwik.core.receive.AbstractReceiver;
import tech.kwik.core.receive.FixedAddressReceiver;
import tech.kwik.core.receive.RawPacket;
import tech.kwik.core.receive.Receiver;
import tech.kwik.core.server.ApplicationProtocolConnectionFactory;
import tech.kwik.core.server.ServerConnectionConfig;
import tech.kwik.core.server.ServerConnectionFactory;
import tech.kwik.core.server.ServerConnector;
import tech.kwik.core.server.ServerConnectorStatisticsMBean;
import tech.kwik.core.server.impl.jmx.ServerConnectorStatistics;
import tech.kwik.core.util.MemoryWatcher;

import javax.management.JMException;
import javax.management.MBeanServer;
import javax.management.ObjectName;
import javax.management.StandardMBean;
import java.io.IOException;
import java.io.InputStream;
import java.lang.management.ManagementFactory;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.nio.ByteBuffer;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.spec.InvalidKeySpecException;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Listens for QUIC connections on a given port. Requires server certificate and corresponding private key.
 */
public class ServerConnectorImpl implements ServerConnector {

    public static final int DEFAULT_CLOSE_TIMEOUT_IN_SECONDS = 30;
    public static final Duration DEFAULT_HANDSHAKE_TIMEOUT = Duration.ofSeconds(30);

    private final Receiver receiver;
    private final AtomicInteger connectionDroppedPacketsCounter = new AtomicInteger();
    private final AtomicInteger maxConnectionQueueSize = new AtomicInteger();
    private final AtomicInteger droppedDatagramFramesCounter = new AtomicInteger();
    private final AtomicInteger maxDatagramHandlerQueueSize = new AtomicInteger();
    private final Logger log;
    private final DatagramSocket serverSocket;
    private TlsServerEngineFactory tlsEngineFactory;
    private final ServerConnectionFactory serverConnectionFactory;
    private ApplicationProtocolRegistry applicationProtocolRegistry;
    private final ConnectionCreator connectionCreator;
    private final ServerConnectionRegistryImpl connectionRegistry;
    private final int connectionIdLength;
    private final Thread serverReceiveLoop;
    private volatile boolean closing;
    private volatile ObjectName statisticsMBeanName;

    /**
     * @deprecated use {@link ServerConnector.Builder} instead
     * @param port
     * @param certificateFile
     * @param certificateKeyFile
     * @param supportedVersions
     * @param requireRetry
     * @param log
     * @throws Exception
     */
    @Deprecated
    public ServerConnectorImpl(int port, InputStream certificateFile, InputStream certificateKeyFile, List<QuicConnection.QuicVersion> supportedVersions, boolean requireRetry, Logger log) throws Exception {
        this(new DatagramSocket(port), certificateFile, certificateKeyFile, supportedVersions, requireRetry, log);
    }

    /**
     * @deprecated use {@link ServerConnector.Builder} instead
     * @param socket
     * @param certificateFile
     * @param certificateKeyFile
     * @param supportedVersions
     * @param requireRetry
     * @param log
     * @throws Exception
     */
    @Deprecated
    public ServerConnectorImpl(DatagramSocket socket, InputStream certificateFile, InputStream certificateKeyFile, List<QuicConnection.QuicVersion> supportedVersions, boolean requireRetry, Logger log) throws Exception {
        this(socket, certificateFile, certificateKeyFile, supportedVersions, getDefaultConfiguration(requireRetry), log);
    }

    private ServerConnectorImpl(DatagramSocket socket, InputStream certificateFile, InputStream certificateKeyFile, List<QuicConnection.QuicVersion> supportedVersions, ServerConnectionConfig configuration, Logger log) throws Exception {
        this(socket, new TlsServerEngineFactory(certificateFile, certificateKeyFile), supportedVersions, configuration, List.of(), DEFAULT_HANDSHAKE_TIMEOUT, AbstractReceiver.DEFAULT_QUEUE_CAPACITY, ServerConnectionThread.DEFAULT_QUEUE_CAPACITY, ConnectionCreator.DEFAULT_QUEUE_CAPACITY, ConnectionCreator.DEFAULT_MAX_CONNECTIONS, QuicConnectionImpl.DEFAULT_DATAGRAM_HANDLER_QUEUE_CAPACITY, log);
    }

    private ServerConnectorImpl(DatagramSocket socket, KeyStore keyStore, String alias, char[] keyPassword, String ecCurve, List<QuicConnection.QuicVersion> supportedVersions, ServerConnectionConfig configuration, Logger log) throws Exception {
        this(socket, new TlsServerEngineFactory(keyStore, alias, keyPassword, ecCurve), supportedVersions, configuration, List.of(), DEFAULT_HANDSHAKE_TIMEOUT, AbstractReceiver.DEFAULT_QUEUE_CAPACITY, ServerConnectionThread.DEFAULT_QUEUE_CAPACITY, ConnectionCreator.DEFAULT_QUEUE_CAPACITY, ConnectionCreator.DEFAULT_MAX_CONNECTIONS, QuicConnectionImpl.DEFAULT_DATAGRAM_HANDLER_QUEUE_CAPACITY, log);
    }

    private ServerConnectorImpl(DatagramSocket socket, TlsServerEngineFactory tlsEngineFactory, List<QuicConnection.QuicVersion> supportedVersions, ServerConnectionConfig configuration, List<TlsConstants.NamedGroup> supportedGroups, Duration handshakeTimeout, int receiveQueueCapacity, int connectionReceiveQueueCapacity, int connectionCreationQueueCapacity, int maxConnections, int datagramHandlerQueueCapacity, Logger log) {
        this.serverSocket = socket;
        this.tlsEngineFactory = tlsEngineFactory;
        this.log = Objects.requireNonNull(log);
        connectionIdLength = configuration.connectionIdLength();

        applicationProtocolRegistry = new ApplicationProtocolRegistry();
        connectionRegistry = new ServerConnectionRegistryImpl(log);
        serverConnectionFactory = new ServerConnectionFactory(serverSocket, tlsEngineFactory,
                configuration, supportedGroups, handshakeTimeout, connectionReceiveQueueCapacity, connectionDroppedPacketsCounter::incrementAndGet,
                datagramHandlerQueueCapacity, droppedDatagramFramesCounter::incrementAndGet, applicationProtocolRegistry, connectionRegistry, this::closed, log);

        receiver = new FixedAddressReceiver(serverSocket, log, exception -> close(), receiveQueueCapacity);

        connectionCreator = new ConnectionCreator(connectionRegistry, configuration, serverConnectionFactory, supportedVersions, serverSocket, connectionCreationQueueCapacity, maxConnections, log);

        serverReceiveLoop = new Thread(this::receiveLoop, "server receive loop");

        new MemoryWatcher(85, log);

        boolean connectionMigrationEnabled = System.getProperty("tech.kwik.server.connection-migration.enabled", "false").equalsIgnoreCase("true");
        if (connectionMigrationEnabled) {
            System.out.println("SECURITY WARNING: Connection migration feature is enabled, but this feature is in development and SHOULD NOT (yet) be used in servers exposed to public networks!");
        }
    }

    // Intentionally private: for use with deprecated constructors only.
    private static ServerConnectionConfig getDefaultConfiguration(boolean requireRetry) {
        return ServerConnectionConfig.builder()
                .maxIdleTimeoutInSeconds(30)
                .maxUnidirectionalStreamBufferSize(1_000_000)
                .maxBidirectionalStreamBufferSize(1_000_000)
                .maxConnectionBufferSize(10_000_000)
                .maxOpenPeerInitiatedUnidirectionalStreams(10)
                .maxOpenPeerInitiatedBidirectionalStreams(100)
                .retryRequired(requireRetry)
                .connectionIdLength(8)
                .build();
    }

    @Override
    public void registerApplicationProtocol(String protocol, ApplicationProtocolConnectionFactory protocolConnectionFactory) {
        applicationProtocolRegistry.registerApplicationProtocol(protocol, protocolConnectionFactory);
    }

    @Override
    public Set<String> getRegisteredApplicationProtocols() {
        return applicationProtocolRegistry.getRegisteredApplicationProtocols();
    }

    @Override
    public void start() {
        connectionCreator.startAcceptingNewConnections();
        receiver.start();

        serverReceiveLoop.start();
        registerStatisticsMBean();
        log.info("Kwik server connector started on port " + serverSocket.getLocalPort() + "; supported application protocols: "
                + applicationProtocolRegistry.getRegisteredApplicationProtocols());
    }

    private void registerStatisticsMBean() {
        try {
            ObjectName name = new ObjectName("tech.kwik:type=ServerConnector,port=" + serverSocket.getLocalPort());
            ServerConnectorStatistics statistics = new ServerConnectorStatistics(receiver, connectionDroppedPacketsCounter::get, this::getAverageConnectionQueueSize, this::getMaxConnectionQueueSize,
                    connectionCreator::getQueueSize, connectionCreator::getDroppedPacketsCount,
                    connectionCreator::getConnectionCount, connectionCreator::getRefusedConnectionsCount,
                    droppedDatagramFramesCounter::get, this::getAverageDatagramHandlerQueueSize, this::getMaxDatagramHandlerQueueSize);
            // The MBean interface must be in an (unconditionally) exported package, because JMX invokes its methods
            // from an unnamed module; as it is not in the same package as the implementation, it must be given explicitly.
            ManagementFactory.getPlatformMBeanServer().registerMBean(new StandardMBean(statistics, ServerConnectorStatisticsMBean.class), name);
            statisticsMBeanName = name;
        }
        catch (JMException e) {
            log.warn("Failed to register server connector statistics MBean: " + e);
        }
    }

    /**
     * Returns the average number of received datagrams waiting to be processed, over all connections that have a
     * receive queue (i.e. that have a connection thread). Connections that are still a candidate are not included.
     * As a side effect, the high water mark of the queue size is updated, see {@link #getMaxConnectionQueueSize()}.
     * @return  the average queue size, or 0 when there are no such connections
     */
    double getAverageConnectionQueueSize() {
        return getAverageQueueSize(connection -> OptionalInt.of(connection.getQueueSize()), maxConnectionQueueSize);
    }

    /**
     * Returns the high water mark of the number of received datagrams waiting to be processed by a single connection.
     * Queue sizes are only sampled by {@link #getAverageConnectionQueueSize()}, so this is the highest value observed
     * in any of those calls.
     * @return  the maximum queue size observed, or 0 when none has been observed yet
     */
    int getMaxConnectionQueueSize() {
        return maxConnectionQueueSize.get();
    }

    /**
     * Returns the average number of received datagram frames waiting to be handled by the datagram handler, over all
     * connections that have a datagram handler queue (i.e. that use the default datagram handler executor).
     * As a side effect, the high water mark of the queue size is updated, see {@link #getMaxDatagramHandlerQueueSize()}.
     * @return  the average queue size, or 0 when there are no such connections
     */
    double getAverageDatagramHandlerQueueSize() {
        return getAverageQueueSize(ServerConnectionThread::getDatagramHandlerQueueSize, maxDatagramHandlerQueueSize);
    }

    /**
     * Returns the high water mark of the number of received datagram frames waiting to be handled by the datagram
     * handler of a single connection. Queue sizes are only sampled by {@link #getAverageDatagramHandlerQueueSize()},
     * so this is the highest value observed in any of those calls.
     * @return  the maximum queue size observed, or 0 when none has been observed yet
     */
    int getMaxDatagramHandlerQueueSize() {
        return maxDatagramHandlerQueueSize.get();
    }

    private double getAverageQueueSize(Function<ServerConnectionThread, OptionalInt> queueSize, AtomicInteger maxQueueSize) {
        IntSummaryStatistics statistics = connectionRegistry.getAllConnections()
                .filter(connection -> connection instanceof ServerConnectionThread)
                .map(connection -> queueSize.apply((ServerConnectionThread) connection))
                .filter(OptionalInt::isPresent)
                .mapToInt(OptionalInt::getAsInt)
                .summaryStatistics();
        if (statistics.getCount() > 0) {
            maxQueueSize.accumulateAndGet(statistics.getMax(), Math::max);
        }
        return statistics.getAverage();
    }

    private void unregisterStatisticsMBean() {
        ObjectName name = statisticsMBeanName;
        if (name != null) {
            statisticsMBeanName = null;
            try {
                MBeanServer mBeanServer = ManagementFactory.getPlatformMBeanServer();
                if (mBeanServer.isRegistered(name)) {
                    mBeanServer.unregisterMBean(name);
                }
            }
            catch (JMException e) {
                log.warn("Failed to unregister server connector statistics MBean: " + e);
            }
        }
    }

    public void stopAcceptingNewConnections() {
        connectionCreator.stopAcceptingNewConnections();
    }

    protected void receiveLoop() {
        while (true) {
            try {
                RawPacket rawPacket = receiver.get((int) Duration.ofDays(10 * 365).toSeconds());
                process(rawPacket);
            }
            catch (InterruptedException e) {
                if (! closing) {
                    log.error("receiver loop interrupted and terminated");
                }
                break;
            }
            catch (Exception runtimeError) {
                log.error("Uncaught exception in server receive loop", runtimeError);
            }
        }
    }

    protected void process(RawPacket rawPacket) {
        ByteBuffer data = rawPacket.getData();
        if (isValidLongHeaderPacket(data)) {
            processLongHeaderPacket(rawPacket.getPeerAddress(), data);
        }
        else if (isValidShortHeaderPacket(data)) {
            processShortHeaderPacket(rawPacket.getPeerAddress(), data);
        }
        else {
            // There is another reason why a long header packet could be invalid (inconsistent connection ID lengths),
            // but specification is only explicit about the incorrect fixed bit:
            // https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2
            // "Fixed Bit: The next bit (0x40) of byte 0 is set to 1, unless the packet is a Version Negotiation packet.
            //  Packets containing a zero value for this bit are not valid packets in this version and MUST be discarded."
            // https://www.rfc-editor.org/rfc/rfc9000.html#section-17.3.1
            // "Fixed Bit: The next bit (0x40) of byte 0 is set to 1. Packets containing a zero value for this bit are
            //  not valid packets in this version and MUST be discarded. "
            log.debug(String.format("Invalid Quic packet (flags: %02x) is discarded", (int) data.get()));
        }
    }

    /**
     * Returns whether the given data represents a valid long header packet, independent of the QUIC version (RFC 8999).
     * See https://www.rfc-editor.org/rfc/rfc8999.html#section-5.1
     * @param data
     * @return
     */
    protected static boolean isValidLongHeaderPacket(ByteBuffer data) {
        // https://www.rfc-editor.org/rfc/rfc8999.html#section-5.1
        // "Long Header Packet {
        //    Header Form (1) = 1,
        //    Version-Specific Bits (7),
        //    Version (32),
        //    Destination Connection ID Length (8),
        //    Destination Connection ID (0..2040),
        //    Source Connection ID Length (8),
        //    Source Connection ID (0..2040),
        //    Version-Specific Data (..),"
        // }"
        // So: flags (1) + version (4) + dcid length (1) + dcid + scid length (1) + scid
        if (data.remaining() > 1 + 4 + 1 + 1) {
            int flags = data.get(0);
            if ((flags & 0x80) == 0x80) {
                int dcidLength = data.get(5) & 0xff;
                if (data.remaining() > 5 + 1 + dcidLength) {
                    int scidLength = data.get(5 + 1 + dcidLength) & 0xff;
                    if (data.remaining() > 5 + 1 + dcidLength + 1 + scidLength) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * Returns whether the given data represents a valid short header packet
     * given the connection ID length used by this server and the QUIC versions supported by this server.
     *
     * @param data
     * @return
     */
    protected boolean isValidShortHeaderPacket(ByteBuffer data) {
        // https://www.rfc-editor.org/rfc/rfc9000.html#section-17.3.1
        // "1-RTT Packet {
        //    Header Form (1) = 0,
        //    Fixed Bit (1) = 1,
        //    Spin Bit (1),
        //    Reserved Bits (2),
        //    Key Phase (1),
        //    Packet Number Length (2),
        //    Destination Connection ID (0..160),
        //    Packet Number (8..32),
        //    Packet Payload (8..),
        //  }"
        if (data.remaining() > 1 + connectionIdLength + 1 + 1) {
            int flags = data.get(0);
            if ((flags & 0xc0) == 0x40) {
                return true;
            }
        }
        return false;
    }

    private void processLongHeaderPacket(InetSocketAddress clientAddress, ByteBuffer data) {
        assert isValidLongHeaderPacket(data);

        // https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2
        // "Long Header Packet {
        //    (...)
        //    Version (32),
        //    Destination Connection ID Length (8),
        //    Destination Connection ID (0..160),
        //    Source Connection ID Length (8),
        //    Source Connection ID (0..160),
        //    Type-Specific Payload (..),
        //  }"
        data.mark();
        int flags = data.get();
        int version = data.getInt();
        int dcidLength = data.get() & 0xff;

        // https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2
        // "The byte following the version contains the length in bytes of the Destination Connection ID field that
        //  follows it. This length is encoded as an 8-bit unsigned integer. In QUIC version 1, this value MUST NOT
        //  exceed 20. Endpoints that receive a version 1 long header with a value larger than 20 MUST drop the packet.
        //  In order to properly form a Version Negotiation packet, servers SHOULD be able to read longer connection IDs
        //  from other QUIC versions."
        if (dcidLength > 20) {
            if (version == Version.QUIC_version_1.getId() || version == Version.QUIC_version_2.getId()) {
                // "MUST drop the packet"
                return;
            }
        }

        byte[] dcid = new byte[dcidLength];
        data.get(dcid);
        data.reset();

        Optional<ServerConnectionProxy> existingConnection = connectionRegistry.isExistingConnection(clientAddress, dcid);
        if (existingConnection.isPresent()) {
            existingConnection.get().parsePackets(0, Instant.now(), data, clientAddress);
        }
        else {
            connectionCreator.processLongHeaderPacket(clientAddress, data);
        }
    }

    private void processShortHeaderPacket(InetSocketAddress clientAddress, ByteBuffer data) {
        byte[] dcid = new byte[connectionIdLength];
        data.position(1);
        data.get(dcid);
        data.rewind();
        Optional<ServerConnectionProxy> connection = connectionRegistry.isExistingConnection(clientAddress, dcid);
        connection.ifPresentOrElse(c -> c.parsePackets(0, Instant.now(), data, clientAddress),
                () -> log.debug("Discarding short header packet addressing non existent connection", dcid));
    }

    private void closed(ServerConnectionImpl connection) {
        ServerConnectionProxy removedConnection = connectionRegistry.removeConnection(connection);
        connectionCreator.connectionClosed();
        removedConnection.dispose();
    }

    protected void closeAllConnections() {
        connectionRegistry.getAllConnections().forEach(ServerConnectionProxy::closeConnection);
    }

    @Override
    public void close() {
        close(Duration.ofSeconds(DEFAULT_CLOSE_TIMEOUT_IN_SECONDS));
    }

    protected void close(Duration timeout) {
        log.info("Shutting down " + this);
        closing = true;
        stopAcceptingNewConnections();
        closeAllConnections();
        connectionRegistry.waitForAllConnectionsToClose(timeout);

        serverReceiveLoop.interrupt();
        receiver.shutdown();
        connectionCreator.shutdown();
        serverSocket.close();
        tlsEngineFactory.dispose();
        unregisterStatisticsMBean();
    }


    @Override
    public String toString() {
        return "ServerConnector[" + serverSocket.getLocalPort() + ":" + applicationProtocolRegistry.getRegisteredApplicationProtocols() + "]";
    }

    public static class BuilderImpl implements Builder {

        private int port;
        private DatagramSocket socket;
        private InputStream certificateFile;
        private InputStream certificateKeyFile;
        private List<QuicConnection.QuicVersion> supportedVersions = new ArrayList<>(List.of(QuicConnection.QuicVersion.V1));
        private ServerConnectionConfig configuration = getDefaultConfiguration(true);
        private Logger log;
        private KeyStore keyStore;
        private String certificateAlias;
        private char[] privateKeyPassword;
        private String ecCurve;
        private List<TlsConstants.NamedGroup> supportedGroups = List.of();
        private Duration handshakeTimeout = DEFAULT_HANDSHAKE_TIMEOUT;
        private int receiveQueueCapacity = AbstractReceiver.DEFAULT_QUEUE_CAPACITY;
        private int connectionReceiveQueueCapacity = ServerConnectionThread.DEFAULT_QUEUE_CAPACITY;
        private int connectionCreationQueueCapacity = ConnectionCreator.DEFAULT_QUEUE_CAPACITY;
        private int maxConnections = ConnectionCreator.DEFAULT_MAX_CONNECTIONS;
        private int datagramHandlerQueueCapacity = QuicConnectionImpl.DEFAULT_DATAGRAM_HANDLER_QUEUE_CAPACITY;

        @Override
        public ServerConnector.Builder withPort(int port) {
            this.port = port;
            return this;
        }

        @Override
        public ServerConnector.Builder withSocket(DatagramSocket socket) {
            this.socket = socket;
            return this;
        }

        /**
         * @deprecated Use withKeyStore instead, which provides support for a broader range of certificate types
         * @param certificateFile
         * @param certificateKeyFile
         * @return
         */
        @Deprecated
        @Override
        public ServerConnector.Builder withCertificate(InputStream certificateFile, InputStream certificateKeyFile) {
            this.certificateFile = Objects.requireNonNull(certificateFile);
            this.certificateKeyFile = Objects.requireNonNull(certificateKeyFile);
            return this;
        }

        @Override
        public ServerConnector.Builder withKeyStore(KeyStore keyStore, String certificateAlias, char[] privateKeyPassword) {
            this.keyStore = Objects.requireNonNull(keyStore);
            this.certificateAlias = Objects.requireNonNull(certificateAlias);
            this.privateKeyPassword = Objects.requireNonNull(privateKeyPassword);
            return this;
        }

        @Override
        public ServerConnector.Builder withKeyStore(KeyStore keyStore, String certificateAlias, char[] privateKeyPassword, String ecCurve) {
            this.keyStore = Objects.requireNonNull(keyStore);
            this.certificateAlias = Objects.requireNonNull(certificateAlias);
            this.privateKeyPassword = Objects.requireNonNull(privateKeyPassword);
            if (ecCurve != null && !List.of("secp256r1", "secp384r1", "secp521r1").contains(ecCurve)) {
                throw new IllegalArgumentException("Invalid EC curve: " + ecCurve);
            }
            this.ecCurve = ecCurve;
            return this;
        }

        @Override
        public ServerConnector.Builder withSupportedVersions(List<QuicConnection.QuicVersion> supportedVersions) {
            this.supportedVersions.addAll(supportedVersions);
            return this;
        }

        @Override
        public ServerConnector.Builder withSupportedVersion(QuicConnection.QuicVersion supportedVersion) {
            this.supportedVersions.add(supportedVersion);
            return this;
        }

        @Override
        public ServerConnector.Builder withConfiguration(ServerConnectionConfig configuration) {
            this.configuration = Objects.requireNonNull(configuration);
            return this;
        }

        @Override
        public ServerConnector.Builder withSupportedGroups(List<TlsConstants.NamedGroup> namedGroups) {
            // The TLS engine treats an empty list as "accept all groups", which must not happen by accident.
            if (namedGroups.isEmpty()) {
                throw new IllegalArgumentException("Supported groups must not be empty");
            }
            if (namedGroups.stream().distinct().count() != namedGroups.size()) {
                throw new IllegalArgumentException("Duplicate supported group(s): " + namedGroups);
            }
            supportedGroups = List.copyOf(namedGroups);
            return this;
        }

        @Override
        public ServerConnector.Builder withHandshakeTimeout(Duration timeout) {
            if (timeout == null || timeout.isNegative() || timeout.isZero()) {
                throw new IllegalArgumentException("Handshake timeout must be positive");
            }
            this.handshakeTimeout = timeout;
            return this;
        }

        @Override
        public ServerConnector.Builder withReceiveQueueCapacity(int capacity) {
            if (capacity <= 0) {
                throw new IllegalArgumentException("Receive queue capacity must be positive");
            }
            this.receiveQueueCapacity = capacity;
            return this;
        }

        @Override
        public ServerConnector.Builder withConnectionReceiveQueueCapacity(int capacity) {
            if (capacity <= 0) {
                throw new IllegalArgumentException("Connection receive queue capacity must be positive");
            }
            this.connectionReceiveQueueCapacity = capacity;
            return this;
        }

        @Override
        public ServerConnector.Builder withConnectionCreationQueueCapacity(int capacity) {
            if (capacity <= 0) {
                throw new IllegalArgumentException("Connection creation queue capacity must be positive");
            }
            this.connectionCreationQueueCapacity = capacity;
            return this;
        }

        @Override
        public ServerConnector.Builder withMaxConnections(int maxConnections) {
            if (maxConnections <= 0) {
                throw new IllegalArgumentException("Maximum number of connections must be positive");
            }
            this.maxConnections = maxConnections;
            return this;
        }

        @Override
        public ServerConnector.Builder withDatagramHandlerQueueCapacity(int capacity) {
            if (capacity <= 0) {
                throw new IllegalArgumentException("Datagram handler queue capacity must be positive");
            }
            this.datagramHandlerQueueCapacity = capacity;
            return this;
        }

        @Override
        public ServerConnector.Builder withLogger(Logger log) {
            this.log = log;
            return this;
        }

        @Override
        public ServerConnector build() throws SocketException, CertificateException {
            if (socket == null && port == 0) {
                throw new IllegalStateException("port number not set");
            }
            if (certificateFile == null && keyStore == null) {
                throw new IllegalStateException("server certificate not set");
            }
            checkSupportedGroupsAvailable();

            if (socket == null) {
                socket = new DatagramSocket(port);
            }

            try {
                TlsServerEngineFactory tlsEngineFactory;
                if (keyStore != null) {
                    tlsEngineFactory = new TlsServerEngineFactory(keyStore, certificateAlias, privateKeyPassword, ecCurve);
                }
                else {
                    tlsEngineFactory = new TlsServerEngineFactory(certificateFile, certificateKeyFile);
                }
                return new ServerConnectorImpl(socket, tlsEngineFactory, supportedVersions, configuration, supportedGroups, handshakeTimeout, receiveQueueCapacity, connectionReceiveQueueCapacity, connectionCreationQueueCapacity, maxConnections, datagramHandlerQueueCapacity, log);
            }
            catch (IOException e) {
                // Impossible, exception is never thrown by TlsServerEngineFactory constructor.
                throw new RuntimeException(e);
            }
            catch (InvalidKeySpecException e) {
                // Impossible, exception is never thrown by TlsServerEngineFactory constructor.
                throw new RuntimeException(e);
            }
        }

        /**
         * Checks that a key exchange is available for all configured groups. The TLS engine silently ignores groups
         * that are not available, so without this check a server restricted to such groups would start normally and
         * then fail every handshake.
         */
        private void checkSupportedGroupsAvailable() {
            if (supportedGroups.isEmpty()) {
                return;
            }
            Set<TlsConstants.NamedGroup> available = new HashSet<>();
            for (KeyExchangeFactory factory : ServiceLoader.load(KeyExchangeFactory.class)) {
                available.addAll(factory.getSupportedGroups());
            }
            List<TlsConstants.NamedGroup> missing = supportedGroups.stream()
                    .filter(group -> !available.contains(group))
                    .collect(Collectors.toList());
            if (!missing.isEmpty()) {
                throw new IllegalArgumentException("Named group(s) not available: " + missing
                        + " (post-quantum hybrid groups require the agent15-pqc artifact and Java 25 or later)");
            }
        }
    }
}
