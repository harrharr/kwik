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
import tech.kwik.core.QuicConnection;
import tech.kwik.core.log.Logger;
import tech.kwik.core.server.impl.ServerConnectorImpl;

import java.io.InputStream;
import java.net.DatagramSocket;
import java.net.SocketException;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.time.Duration;
import java.util.List;
import java.util.Set;

/**
 * Listens for QUIC connections on a given port. Requires server certificate and corresponding private key.
 */
public interface ServerConnector extends AutoCloseable {

    /**
     * Register the provided protocol connection factory with this connector, using the provided protocol.
     * @param protocol
     * @param protocolConnectionFactory
     */
    void registerApplicationProtocol(String protocol, ApplicationProtocolConnectionFactory protocolConnectionFactory);

    /**
     * Returns a set of registered protocol ALPNs.
     */
    Set<String> getRegisteredApplicationProtocols();

    void start();

    /**
     * Closes the server connector and releases all resources. This includes refusing new connections and
     * properly closing all existing connections. This method returns after all connections are closed or after
     * a fixed timeout.
     */
    void close();

    static Builder builder() {
        return new ServerConnectorImpl.BuilderImpl();
    }

    interface Builder {

        Builder withPort(int port);

        Builder withSocket(DatagramSocket socket);

        @Deprecated
        Builder withCertificate(InputStream certificateFile, InputStream certificateKeyFile);

        Builder withKeyStore(KeyStore keyStore, String certificateAlias, char[] privateKeyPassword);

        /**
         * Adds the given key store to the server connector. The key store should contain the server certificate or
         * certificate chain and the corresponding private key. The key must be protected by the given password.
         * The name of the EC-curve can be specified for cases where it cannot be automatically determined from the
         * server certificate.
         * @param keyStore
         * @param certificateAlias
         * @param privateKeyPassword
         * @param ecCurve  The name of the EC-curve used by the public key in the certificate. If null, the curve is
         *                 determined from the certificate (if possible). Valid values are "secp256r1", "secp384r1" and "secp521r1".
         * @return
         */
        Builder withKeyStore(KeyStore keyStore, String certificateAlias, char[] privateKeyPassword, String ecCurve);

        Builder withSupportedVersions(List<QuicConnection.QuicVersion> supportedVersions);

        Builder withSupportedVersion(QuicConnection.QuicVersion supportedVersion);

        Builder withConfiguration(ServerConnectionConfig configuration);

        /**
         * Restricts the TLS named groups this server accepts for key exchange. A client that offers none of these groups
         * fails the handshake. If this method is not called, all available groups are accepted.
         * <p>
         * The list is a set of acceptable groups, not an order of preference: the server selects the first key share of
         * the client that is in the list. So, to enforce a post-quantum key exchange, the list must contain post-quantum
         * groups only; with {@code X25519MLKEM768, x25519}, a client preferring {@code x25519} gets a classical exchange.
         * <p>
         * The post-quantum hybrid groups are provided by the {@code tech.kwik:agent15-pqc} artifact, which must be
         * present at runtime and requires Java 25 or later.
         * Calling this method more than once replaces the groups set by the previous call.
         * @param namedGroups  the named groups to accept, must not be empty
         * @return  the builder
         * @throws IllegalArgumentException  if the list is empty or contains duplicates
         */
        Builder withSupportedGroups(List<TlsConstants.NamedGroup> namedGroups);

        /**
         * Sets the maximum duration of the QUIC handshake. If the handshake of a connection is not completed within
         * this time (measured from the moment the connection is created, i.e. when a valid ClientHello is received),
         * the connection is dropped: it is closed without sending anything to the client and all its resources are
         * released. If this method is not called, the default handshake timeout of 30 seconds is used.
         * @param timeout  the maximum handshake duration, must be positive (and not null)
         * @return  the builder
         * @throws IllegalArgumentException  if the timeout is not positive
         */
        Builder withHandshakeTimeout(Duration timeout);

        /**
         * Sets the capacity of the queue that holds received UDP datagrams until the server connector processes them.
         * When the queue is full, newly received datagrams are dropped. If this method is not called, the default
         * capacity of 1024 datagrams is used.
         * @param capacity  the maximum number of datagrams in the receive queue, must be positive
         * @return  the builder
         * @throws IllegalArgumentException  if the capacity is not positive
         */
        Builder withReceiveQueueCapacity(int capacity);

        /**
         * Sets the capacity of the per-connection queue that holds received UDP datagrams until the connection processes
         * them. When the queue of a connection is full, newly received datagrams for that connection are dropped.
         * If this method is not called, the default capacity of 64 datagrams is used.
         * @param capacity  the maximum number of datagrams in the receive queue of each connection, must be positive
         * @return  the builder
         * @throws IllegalArgumentException  if the capacity is not positive
         */
        Builder withConnectionReceiveQueueCapacity(int capacity);

        /**
         * Sets the capacity of the queue that holds received packets that do not belong to an existing connection (such
         * as initial packets that may create a new connection) until they are processed. When the queue is full, newly
         * received packets for new connections are dropped. If this method is not called, the default capacity of 256
         * packets is used.
         * @param capacity  the maximum number of packets in the connection creation queue, must be positive
         * @return  the builder
         * @throws IllegalArgumentException  if the capacity is not positive
         */
        Builder withConnectionCreationQueueCapacity(int capacity);

        /**
         * Sets the capacity of the per-connection queue that holds received datagram frames (RFC 9221) until the
         * datagram handler processes them. This applies only to connections whose datagram handler is set with
         * {@link tech.kwik.core.DatagramExtension#setDatagramHandler(java.util.function.Consumer)}; when an executor is
         * passed to {@link tech.kwik.core.DatagramExtension#setDatagramHandler(java.util.function.Consumer, java.util.concurrent.ExecutorService)},
         * the queueing behaviour is determined by that executor. When the queue of a connection is full, newly received
         * datagram frames for that connection are dropped. If this method is not called, the default capacity of 64
         * datagram frames is used.
         * @param capacity  the maximum number of datagram frames in the datagram handler queue of each connection, must be positive
         * @return  the builder
         * @throws IllegalArgumentException  if the capacity is not positive
         */
        Builder withDatagramHandlerQueueCapacity(int capacity);

        /**
         * Sets the maximum number of connections this server connector maintains at the same time. When the maximum
         * is reached, a client trying to set up a new connection receives an Initial packet with a CONNECTION_REFUSED
         * error. Connections that are closing or draining still count until they are terminated. If this method is not
         * called, the default maximum of 1,000 connections is used.
         * @param maxConnections  the maximum number of connections, must be positive
         * @return  the builder
         * @throws IllegalArgumentException  if the maximum is not positive
         */
        Builder withMaxConnections(int maxConnections);

        Builder withLogger(Logger log);

        /**
         * Builds the server connector.
         * @return
         * @throws SocketException       if the connector could not create a DatagramSocket or could not bind it to the given port
         * @throws IllegalArgumentException  if a group set with {@link #withSupportedGroups(List)} is not available at runtime
         * @throws CertificateException  if the certificate's signature algorithm is not supported, or the EC-curve cannot be determined.
         * In the latter case, use the
         * {@link #withKeyStore(KeyStore keyStore, String certificateAlias, char[] privateKeyPassword, String ecCurve)}
         * method to explicitly specify the EC-curve.
         */
        ServerConnector build() throws SocketException, CertificateException;
    }
}
