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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import tech.kwik.agent15.extension.ApplicationLayerProtocolNegotiationExtension;
import tech.kwik.core.common.EncryptionLevel;
import tech.kwik.core.crypto.ConnectionSecrets;
import tech.kwik.core.frame.AckFrame;
import tech.kwik.core.frame.CryptoFrame;
import tech.kwik.core.frame.Padding;
import tech.kwik.core.frame.PingFrame;
import tech.kwik.core.frame.QuicFrame;
import tech.kwik.core.impl.Role;
import tech.kwik.core.impl.TransportParameters;
import tech.kwik.core.impl.Version;
import tech.kwik.core.impl.VersionHolder;
import tech.kwik.core.log.Logger;
import tech.kwik.core.log.NullLogger;
import tech.kwik.core.packet.InitialPacket;
import tech.kwik.core.send.SenderImpl;
import tech.kwik.core.server.ApplicationProtocolConnection;
import tech.kwik.core.server.ApplicationProtocolConnectionFactory;
import tech.kwik.core.server.ServerConnectionConfig;
import tech.kwik.core.server.ServerConnector;
import tech.kwik.core.test.FieldReader;
import tech.kwik.core.tls.ClientHelloBuilder;
import tech.kwik.core.tls.QuicTransportParametersExtension;
import tech.kwik.core.util.Bytes;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Sends hand-crafted datagrams to a server connector running on the loopback interface, to test how the connector,
 * the connection creator and the connection handle them together.
 */
@Timeout(30)
class ServerConnectorInitialPacketsIntegrationTest {

    private static final String ALPN = "test-initials";

    private final Version version = Version.getDefault();
    private final byte[] odcid = new byte[] { 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08 };
    private final byte[] clientScid = new byte[] { 0x0c, 0x0c, 0x0c, 0x0c };
    private ServerConnector serverConnector;
    private InetSocketAddress serverAddress;
    private DatagramSocket clientSocket;

    @BeforeEach
    void startServer() throws Exception {
        DatagramSocket serverSocket = new DatagramSocket(0);
        serverAddress = new InetSocketAddress(InetAddress.getLoopbackAddress(), serverSocket.getLocalPort());
        serverConnector = ServerConnector.builder()
                .withSocket(serverSocket)
                .withCertificate(getClass().getResourceAsStream("localhost.pem"), getClass().getResourceAsStream("localhost.key"))
                .withConfiguration(ServerConnectionConfig.builder()
                        .maxIdleTimeoutInSeconds(10)
                        .maxOpenPeerInitiatedBidirectionalStreams(10)
                        .maxOpenPeerInitiatedUnidirectionalStreams(0)
                        .build())
                .withLogger(new NullLogger())
                .build();
        serverConnector.registerApplicationProtocol(ALPN, (ApplicationProtocolConnectionFactory) (protocol, connection) -> new ApplicationProtocolConnection() {});
        serverConnector.start();

        clientSocket = new DatagramSocket(0, InetAddress.getLoopbackAddress());
        clientSocket.setSoTimeout(100);
    }

    @AfterEach
    void stopServer() {
        clientSocket.close();
        ((ServerConnectorImpl) serverConnector).close(Duration.ofMillis(100));
    }

    //region coalesced initial packets
    @Test
    void whenFirstDatagramContainsCoalescedInitialPacketsAllOfThemShouldBeProcessed() throws Exception {
        // Given
        CryptoFrame clientHello = new CryptoFrame(version, createClientHello());
        byte[] clientHelloInitial = createClientInitial(0, List.of(clientHello));
        byte[] pingInitial = createClientInitial(1, List.of(new PingFrame()));
        // Padding outside the packets: zeros after the last packet, to make the datagram 1200 bytes long
        byte[] datagramPadding = new byte[1200 - clientHelloInitial.length - pingInitial.length];

        // When
        sendDatagram(clientHelloInitial, pingInitial, datagramPadding);

        // Then
        assertThat(collectAcknowledgedInitialPackets(Duration.ofSeconds(5), 0L, 1L)).contains(0L, 1L);
    }
    //endregion

    //region anti-amplification limit
    @Test
    void whenFirstDatagramContainsCoalescedPacketsAntiAmplificationLimitShouldBeBasedOnDatagramSizeCountedOnce() throws Exception {
        // Given
        CryptoFrame clientHello = new CryptoFrame(version, createClientHello());
        byte[] clientHelloInitial = createClientInitial(0, List.of(clientHello));
        byte[] pingInitial = createClientInitial(1, List.of(new PingFrame()));
        byte[] datagramPadding = new byte[1200 - clientHelloInitial.length - pingInitial.length];

        // When
        sendDatagram(clientHelloInitial, pingInitial, datagramPadding);
        // When the second packet is acknowledged, the complete datagram has been processed (the anti-amplification
        // limit is updated before the packets are parsed).
        assertThat(collectAcknowledgedInitialPackets(Duration.ofSeconds(5), 0L, 1L)).contains(0L, 1L);

        // Then
        // https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1
        // "Prior to validating the client address, servers MUST NOT send more than three times as many bytes as the
        //  number of bytes they have received."
        SenderImpl sender = getServerConnection().getSender();
        Integer antiAmplificationLimit = (Integer) new FieldReader(sender, SenderImpl.class.getDeclaredField("antiAmplificationLimit")).read();
        assertThat(antiAmplificationLimit).isEqualTo(3 * 1200);
    }
    //endregion

    //region client hello split over multiple packets
    @Test
    void whenClientHelloIsSplitOverCoalescedInitialPacketsAllOfThemShouldBeProcessed() throws Exception {
        // Given
        CryptoFrame[] clientHelloParts = splitClientHello();
        byte[] firstInitial = createClientInitial(0, List.of(clientHelloParts[0]));
        byte[] secondInitial = createPaddedClientInitial(1, List.of(clientHelloParts[1]), 1200 - firstInitial.length);

        // When
        sendDatagram(firstInitial, secondInitial);

        // Then
        assertThat(collectAcknowledgedInitialPackets(Duration.ofSeconds(5), 0L, 1L)).contains(0L, 1L);
    }

    @Test
    void whenClientHelloIsSplitOverSeparateDatagramsAllOfThemShouldBeProcessed() throws Exception {
        // Given
        CryptoFrame[] clientHelloParts = splitClientHello();
        byte[] firstInitial = createPaddedClientInitial(0, List.of(clientHelloParts[0]), 1200);
        byte[] secondInitial = createPaddedClientInitial(1, List.of(clientHelloParts[1]), 1200);

        // When
        sendDatagram(firstInitial);
        sendDatagram(secondInitial);

        // Then
        assertThat(collectAcknowledgedInitialPackets(Duration.ofSeconds(5), 0L, 1L)).contains(0L, 1L);
    }
    //endregion

    //region helper methods
    private ServerConnectionImpl getServerConnection() throws Exception {
        ServerConnectionRegistryImpl connectionRegistry = (ServerConnectionRegistryImpl) new FieldReader(serverConnector, "connectionRegistry").read();
        ServerConnectionThread connectionThread = connectionRegistry.getAllConnections()
                .filter(connection -> connection instanceof ServerConnectionThread)
                .map(connection -> (ServerConnectionThread) connection)
                .findFirst()
                .orElseThrow();
        return (ServerConnectionImpl) new FieldReader(connectionThread, "serverConnection").read();
    }

    private void sendDatagram(byte[]... packets) throws Exception {
        ByteBuffer datagram = ByteBuffer.allocate(Arrays.stream(packets).mapToInt(packet -> packet.length).sum());
        Arrays.stream(packets).forEach(datagram::put);
        assertThat(datagram.position()).isGreaterThanOrEqualTo(1200);
        clientSocket.send(new DatagramPacket(datagram.array(), datagram.position(), serverAddress));
    }

    private CryptoFrame[] splitClientHello() {
        byte[] clientHello = createClientHello();
        int splitOffset = clientHello.length / 2;
        return new CryptoFrame[] {
                new CryptoFrame(version, 0, Arrays.copyOfRange(clientHello, 0, splitOffset)),
                new CryptoFrame(version, splitOffset, Arrays.copyOfRange(clientHello, splitOffset, clientHello.length))
        };
    }

    private byte[] createClientHello() {
        TransportParameters transportParameters = new TransportParameters();
        transportParameters.setInitialSourceConnectionId(clientScid);
        QuicTransportParametersExtension transportParametersExtension = new QuicTransportParametersExtension(version, transportParameters, Role.Client);
        ApplicationLayerProtocolNegotiationExtension alpnExtension = new ApplicationLayerProtocolNegotiationExtension(ALPN);
        return new ClientHelloBuilder()
                .withExtension(Bytes.bytesToHex(transportParametersExtension.getBytes()))
                .withExtension(Bytes.bytesToHex(alpnExtension.getBytes()))
                .buildBinary();
    }

    private byte[] createClientInitial(int packetNumber, List<QuicFrame> frames) throws Exception {
        // Mutable copy, because generating the packet bytes might add padding to the frames
        InitialPacket initialPacket = new InitialPacket(version, clientScid, odcid, null, new ArrayList<>(frames));
        initialPacket.setPacketNumber(packetNumber);
        ConnectionSecrets secrets = new ConnectionSecrets(VersionHolder.with(version), Role.Client, null, new NullLogger());
        secrets.computeInitialKeys(odcid);
        return initialPacket.generatePacketBytes(secrets.getOwnAead(EncryptionLevel.Initial));
    }

    /**
     * Creates an initial packet that is padded to (at least) the given length.
     */
    private byte[] createPaddedClientInitial(int packetNumber, List<QuicFrame> frames, int length) throws Exception {
        int unpaddedLength = createClientInitial(packetNumber, frames).length;
        List<QuicFrame> paddedFrames = new ArrayList<>(frames);
        paddedFrames.add(new Padding(length - unpaddedLength));
        return createClientInitial(packetNumber, paddedFrames);
    }

    /**
     * Receives datagrams from the server and collects the packet numbers acknowledged by its Initial packets, until all
     * expected packet numbers are acknowledged or the timeout expires.
     * @return  all packet numbers acknowledged by the server
     */
    private Set<Long> collectAcknowledgedInitialPackets(Duration timeout, Long... expectedPacketNumbers) throws Exception {
        ConnectionSecrets secrets = new ConnectionSecrets(VersionHolder.with(version), Role.Client, null, new NullLogger());
        secrets.computeInitialKeys(odcid);
        Logger log = new NullLogger();

        Set<Long> acknowledged = new HashSet<>();
        long deadline = System.currentTimeMillis() + timeout.toMillis();
        byte[] receiveBuffer = new byte[1500];
        while (!acknowledged.containsAll(List.of(expectedPacketNumbers)) && System.currentTimeMillis() < deadline) {
            DatagramPacket received = new DatagramPacket(receiveBuffer, receiveBuffer.length);
            try {
                clientSocket.receive(received);
            }
            catch (SocketTimeoutException timeoutExpired) {
                continue;
            }
            ByteBuffer data = ByteBuffer.wrap(received.getData(), 0, received.getLength());
            int flags = data.get(0);
            int packetVersion = data.getInt(1);
            // Only an Initial packet can acknowledge an Initial packet, and an Initial is always the first in a datagram.
            if (InitialPacket.isInitial(flags, packetVersion)) {
                InitialPacket initialPacket = new InitialPacket(version);
                initialPacket.parse(data, secrets.getPeerAead(EncryptionLevel.Initial), 0, log, 0);
                initialPacket.getFrames().stream()
                        .filter(frame -> frame instanceof AckFrame)
                        .flatMap(frame -> ((AckFrame) frame).getAckedPacketNumbers(0, Long.MAX_VALUE))
                        .forEach(acknowledged::add);
            }
        }
        return acknowledged;
    }
    //endregion
}
