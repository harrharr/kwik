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
package tech.kwik.core.server;

import tech.kwik.agent15.TlsConstants;
import tech.kwik.agent15.engine.TlsServerEngineFactory;
import tech.kwik.core.crypto.CryptoStream;
import tech.kwik.core.impl.QuicConnectionImpl;
import tech.kwik.core.impl.Version;
import tech.kwik.core.log.Logger;
import tech.kwik.core.packet.InitialPacket;
import tech.kwik.core.packet.PacketMetaData;
import tech.kwik.core.server.impl.ApplicationProtocolRegistry;
import tech.kwik.core.server.impl.ServerConnectionImpl;
import tech.kwik.core.server.impl.ServerConnectionProxy;
import tech.kwik.core.server.impl.ServerConnectionThread;
import tech.kwik.core.server.impl.ServerConnectorImpl;
import tech.kwik.core.util.Bytes;

import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;

import static tech.kwik.core.server.Constants.MAXIMUM_CONNECTION_ID_LENGTH;
import static tech.kwik.core.server.Constants.MINIMUM_CONNECTION_ID_LENGTH;


public class ServerConnectionFactory {

    private final Logger log;
    private final TlsServerEngineFactory tlsServerEngineFactory;
    private final ApplicationProtocolRegistry applicationProtocolRegistry;
    private final DatagramSocket serverSocket;
    private final Consumer<ServerConnectionImpl> closeCallback;
    private final ServerConnectionRegistry connectionRegistry;
    private final ServerConnectionConfig configuration;
    private final List<TlsConstants.NamedGroup> supportedGroups;
    private final Duration handshakeTimeout;
    private final int connectionReceiveQueueCapacity;
    private final Runnable connectionDatagramDroppedCallback;
    private final int datagramHandlerQueueCapacity;
    private final Runnable datagramFrameDroppedCallback;

    public ServerConnectionFactory(DatagramSocket serverSocket, TlsServerEngineFactory tlsServerEngineFactory,
                                   ServerConnectionConfig configuration, ApplicationProtocolRegistry applicationProtocolRegistry,
                                   ServerConnectionRegistry connectionRegistry, Consumer<ServerConnectionImpl> closeCallback, Logger log)
    {
        this(serverSocket, tlsServerEngineFactory, configuration, List.of(), applicationProtocolRegistry, connectionRegistry, closeCallback, log);
    }

    /**
     * @param supportedGroups  the named groups accepted for key exchange; when empty, all available groups are accepted
     */
    public ServerConnectionFactory(DatagramSocket serverSocket, TlsServerEngineFactory tlsServerEngineFactory,
                                   ServerConnectionConfig configuration, List<TlsConstants.NamedGroup> supportedGroups,
                                   ApplicationProtocolRegistry applicationProtocolRegistry,
                                   ServerConnectionRegistry connectionRegistry, Consumer<ServerConnectionImpl> closeCallback, Logger log)
    {
        this(serverSocket, tlsServerEngineFactory, configuration, supportedGroups, ServerConnectorImpl.DEFAULT_HANDSHAKE_TIMEOUT, applicationProtocolRegistry, connectionRegistry, closeCallback, log);
    }

    /**
     * @param supportedGroups   the named groups accepted for key exchange; when empty, all available groups are accepted
     * @param handshakeTimeout  maximum duration of the handshake, after which the connection is silently dropped
     */
    public ServerConnectionFactory(DatagramSocket serverSocket, TlsServerEngineFactory tlsServerEngineFactory,
                                   ServerConnectionConfig configuration, List<TlsConstants.NamedGroup> supportedGroups,
                                   Duration handshakeTimeout, ApplicationProtocolRegistry applicationProtocolRegistry,
                                   ServerConnectionRegistry connectionRegistry, Consumer<ServerConnectionImpl> closeCallback, Logger log)
    {
        this(serverSocket, tlsServerEngineFactory, configuration, supportedGroups, handshakeTimeout, ServerConnectionThread.DEFAULT_QUEUE_CAPACITY, () -> {},
                QuicConnectionImpl.DEFAULT_DATAGRAM_HANDLER_QUEUE_CAPACITY, () -> {}, applicationProtocolRegistry, connectionRegistry, closeCallback, log);
    }

    /**
     * @param supportedGroups                 the named groups accepted for key exchange; when empty, all available groups are accepted
     * @param handshakeTimeout                maximum duration of the handshake, after which the connection is silently dropped
     * @param connectionReceiveQueueCapacity  maximum number of received datagrams per connection waiting to be processed
     * @param connectionDatagramDroppedCallback  called for each datagram that is dropped because the receive queue of a connection is full
     * @param datagramHandlerQueueCapacity    maximum number of received datagram frames per connection waiting to be handled by the datagram handler
     * @param datagramFrameDroppedCallback    called for each datagram frame that is dropped because the datagram handler queue of a connection is full
     */
    public ServerConnectionFactory(DatagramSocket serverSocket, TlsServerEngineFactory tlsServerEngineFactory,
                                   ServerConnectionConfig configuration, List<TlsConstants.NamedGroup> supportedGroups,
                                   Duration handshakeTimeout, int connectionReceiveQueueCapacity, Runnable connectionDatagramDroppedCallback,
                                   int datagramHandlerQueueCapacity, Runnable datagramFrameDroppedCallback,
                                   ApplicationProtocolRegistry applicationProtocolRegistry,
                                   ServerConnectionRegistry connectionRegistry, Consumer<ServerConnectionImpl> closeCallback, Logger log)
    {
        if (configuration.connectionIdLength() > MAXIMUM_CONNECTION_ID_LENGTH || configuration.connectionIdLength() < MINIMUM_CONNECTION_ID_LENGTH) {
            throw new IllegalArgumentException();
        }
        this.tlsServerEngineFactory = tlsServerEngineFactory;
        this.configuration = configuration;
        this.supportedGroups = supportedGroups;
        this.handshakeTimeout = Objects.requireNonNull(handshakeTimeout);
        this.connectionReceiveQueueCapacity = connectionReceiveQueueCapacity;
        this.connectionDatagramDroppedCallback = Objects.requireNonNull(connectionDatagramDroppedCallback);
        this.datagramHandlerQueueCapacity = datagramHandlerQueueCapacity;
        this.datagramFrameDroppedCallback = Objects.requireNonNull(datagramFrameDroppedCallback);
        this.applicationProtocolRegistry = applicationProtocolRegistry;
        this.connectionRegistry = connectionRegistry;
        this.closeCallback = closeCallback;
        this.log = log;
        this.serverSocket = serverSocket;
    }

    /**
     * Creates new server connection.
     *
     * @param version       quic version used
     * @param clientAddress the address of the client
     * @param scid          the source connection id used by the client
     * @param originalDcid  the original destination id used by the client
     * @param retryScid     the source connection id of the Retry packet sent by the server, or null if no retry was sent
     * @param cryptoStream  stream containing crypto data already received on encryption level Initial
     * @return
     */
    public ServerConnectionImpl createNewConnection(Version version, InetSocketAddress clientAddress, byte[] scid, byte[] originalDcid, byte[] retryScid, CryptoStream cryptoStream) {
        ServerConnectionImpl connection = new ServerConnectionImpl(version, serverSocket, clientAddress, scid, originalDcid, retryScid, cryptoStream,
                tlsServerEngineFactory, configuration, supportedGroups, applicationProtocolRegistry, connectionRegistry, closeCallback, handshakeTimeout,
                datagramHandlerQueueCapacity, datagramFrameDroppedCallback, log);

        log.info("Creating new connection with version " + version + " for odcid " + Bytes.bytesToHex(originalDcid)
                + " with " + clientAddress.getAddress().getHostAddress() + ": " + Bytes.bytesToHex(connection.getInitialConnectionId()));

        return connection;
    }

    public ServerConnectionProxy createServerConnectionProxy(ServerConnectionImpl connection, List<InitialPacket> initialPackets, ByteBuffer data, PacketMetaData metaData) {
        return new ServerConnectionThread(connection, initialPackets, data, metaData, connectionReceiveQueueCapacity, connectionDatagramDroppedCallback, log);
    }
}
