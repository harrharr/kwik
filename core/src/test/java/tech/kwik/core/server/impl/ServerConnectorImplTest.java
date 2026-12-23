/*
 * Copyright © 2020. 2021, 2022, 2023, 2024, 2025, 2026 Peter Doornbosch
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
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import tech.kwik.core.QuicConnection;
import tech.kwik.core.impl.Version;
import tech.kwik.core.log.SysOutLogger;
import tech.kwik.core.receive.RawPacket;
import tech.kwik.core.server.ApplicationProtocolConnectionFactory;
import tech.kwik.core.server.ServerConnector;
import tech.kwik.core.test.ByteUtils;
import tech.kwik.core.test.FieldReader;
import tech.kwik.core.test.FieldSetter;

import java.io.InputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.OptionalInt;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.*;
import static tech.kwik.core.server.impl.ServerConnectorImpl.isValidLongHeaderPacket;


class ServerConnectorImplTest {

    private ServerConnectorImpl server;
    private DatagramSocket serverSocket;

    @BeforeEach
    void initObjectUnderTest() throws Exception {
        InputStream certificate = getClass().getResourceAsStream("localhost.pem");
        InputStream privateKey = getClass().getResourceAsStream("localhost.key");
        serverSocket = mock(DatagramSocket.class);
        server = new ServerConnectorImpl(serverSocket, certificate, privateKey, List.of(QuicConnection.QuicVersion.V1), false, new SysOutLogger());
        server.registerApplicationProtocol("hq-interop", Mockito.mock(ApplicationProtocolConnectionFactory.class));
    }

    @AfterEach
    void closeServerConnector() throws Exception {
        server.close(Duration.ofMillis(30));
    }

    //region long header packets
    @Test
    void longHeaderPacketForExistingConnectionShouldBePassedToThatConnection() throws Exception {
        // Given
        ServerConnectionProxy existingConnection = mock(ServerConnectionProxy.class);
        getConnectionRegistry().registerConnection(existingConnection, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 });
        ConnectionCreator connectionCreator = installMockConnectionCreator();

        // When
        server.process(createPacket(createLongHeaderPacket(Version.QUIC_version_1.getId(), new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 })));

        // Then
        verify(existingConnection).parsePackets(anyInt(), any(Instant.class), argThat(data -> data.position() == 0), any(InetSocketAddress.class));
        verify(connectionCreator, never()).processLongHeaderPacket(any(InetSocketAddress.class), any(ByteBuffer.class));
    }

    @Test
    void longHeaderPacketForUnknownConnectionShouldBePassedToConnectionCreator() throws Exception {
        // Given
        ConnectionCreator connectionCreator = installMockConnectionCreator();

        // When
        server.process(createPacket(createLongHeaderPacket(Version.QUIC_version_1.getId(), new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 })));

        // Then
        verify(connectionCreator).processLongHeaderPacket(any(InetSocketAddress.class), argThat(data -> data.position() == 0));
    }

    @Test
    void version1PacketWithDestinationConnectionIdLongerThan20ShouldBeDropped() throws Exception {
        // Given
        ConnectionCreator connectionCreator = installMockConnectionCreator();

        // When
        server.process(createPacket(createLongHeaderPacket(Version.QUIC_version_1.getId(), new byte[21])));

        // Then
        verify(connectionCreator, never()).processLongHeaderPacket(any(InetSocketAddress.class), any(ByteBuffer.class));
    }

    @Test
    void unsupportedVersionPacketWithDestinationConnectionIdLongerThan20ShouldBePassedToConnectionCreator() throws Exception {
        // Given
        ConnectionCreator connectionCreator = installMockConnectionCreator();

        // When
        server.process(createPacket(createLongHeaderPacket(0xabababab, new byte[21])));

        // Then
        verify(connectionCreator).processLongHeaderPacket(any(InetSocketAddress.class), any(ByteBuffer.class));
    }

    @Test
    void truncatedLongHeaderPacketShouldBeIgnoredWithoutException() {
        // Given
        ByteBuffer buffer = ByteBuffer.wrap(ByteUtils.hexToBytes("c0 00000001 08 0102030405060708".replace(" ", "")));

        // When
        server.process(createPacket(buffer));
    }

    @Test
    void longHeaderPacketWithInvalidSourceConnectionIdLengthShouldBeIgnoredWithoutException() {
        // Given
        ByteBuffer buffer = ByteBuffer.wrap(ByteUtils.hexToBytes("c0 00000001 08 0102030405060708 ff".replace(" ", "")));

        // When
        server.process(createPacket(buffer));
    }
    //endregion

    //region close connection
    @Test
    void closingConnectionsShouldCloseConnections() throws Exception {
        // Given
        ServerConnectionProxy connection = mock(ServerConnectionProxy.class);
        getConnectionRegistry().registerConnection(connection, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 });

        // When
        server.closeAllConnections();

        // Then
        verify(connection, atLeastOnce()).closeConnection();
    }
    //endregion

    //region RFC-8889
    @Test
    void testIsValidLongHeaderPacketAccordingToRFC8889() {
        assertThat(isValidLongHeaderPacket(toByteBuffer("c0 00000001 08 0102030405060708 0c 0102030405060708090a0b0c cafe babe"))).isTrue();
        assertThat(isValidLongHeaderPacket(toByteBuffer("c0 00000001 08 0102030405060708 08 010203"))).isFalse();
        assertThat(isValidLongHeaderPacket(toByteBuffer("c0 00000001 08 0102030405060708 08"))).isFalse();
        assertThat(isValidLongHeaderPacket(toByteBuffer("c0 00000001 08 0102030405060708"))).isFalse();
        assertThat(isValidLongHeaderPacket(toByteBuffer("c0 00000001 08 01020304050607"))).isFalse();
        assertThat(isValidLongHeaderPacket(toByteBuffer("c0 00000001 00 00"))).isFalse();
        assertThat(isValidLongHeaderPacket(toByteBuffer("40 00000001 08 0102030405060708 0c 0102030405060708090a0b0c cafe babe"))).isFalse();
    }
    //endregion

    //region close server connector
    @Disabled  // flaky
    @Test
    void afterCloseNoAdditionalThreadsShouldBePresent() throws Exception {
        // Given
        List<String> threadsBefore = getActiveThreadNames();
        // Initialize server object (another one) after threadsBefore is determined
        initObjectUnderTest();

        // When
        server.start();
        Thread.sleep(10);

        List<String> threadsDuring = getActiveThreadNames();

        server.close();
        Thread.sleep(10);

        // Then
        List<String> threadsAfter = getActiveThreadNames();
        assertThat(threadsAfter).containsExactlyInAnyOrderElementsOf(threadsBefore);
        assertThat(threadsDuring.size()).isGreaterThan(threadsBefore.size());  // Just to be sure that threads are started
    }

    @Test
    void afterCloseSocketShouldBeClosed() throws InterruptedException {
        // When
        server.start();
        Thread.sleep(10);
        server.close();

        // Then
        verify(serverSocket, atLeastOnce()).close();
    }
    //endregion

    //region handshake timeout
    @Test
    void handshakeTimeoutMustBePositive() {
        assertThatThrownBy(() -> ServerConnector.builder().withHandshakeTimeout(Duration.ZERO))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ServerConnector.builder().withHandshakeTimeout(Duration.ofSeconds(-1)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ServerConnector.builder().withHandshakeTimeout(null))
                .isInstanceOf(IllegalArgumentException.class);
    }
    //endregion

    //region receive queue capacity
    @Test
    void receiveQueueCapacityMustBePositive() {
        assertThatThrownBy(() -> ServerConnector.builder().withReceiveQueueCapacity(0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ServerConnector.builder().withReceiveQueueCapacity(-1))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void connectionReceiveQueueCapacityMustBePositive() {
        assertThatThrownBy(() -> ServerConnector.builder().withConnectionReceiveQueueCapacity(0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ServerConnector.builder().withConnectionReceiveQueueCapacity(-1))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void connectionCreationQueueCapacityMustBePositive() {
        assertThatThrownBy(() -> ServerConnector.builder().withConnectionCreationQueueCapacity(0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ServerConnector.builder().withConnectionCreationQueueCapacity(-1))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void datagramHandlerQueueCapacityMustBePositive() {
        assertThatThrownBy(() -> ServerConnector.builder().withDatagramHandlerQueueCapacity(0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ServerConnector.builder().withDatagramHandlerQueueCapacity(-1))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void maxConnectionsMustBePositive() {
        assertThatThrownBy(() -> ServerConnector.builder().withMaxConnections(0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ServerConnector.builder().withMaxConnections(-1))
                .isInstanceOf(IllegalArgumentException.class);
    }
    //endregion

    //region average connection queue size
    @Test
    void averageConnectionQueueSizeShouldBeZeroWhenThereAreNoConnections() {
        assertThat(server.getAverageConnectionQueueSize()).isEqualTo(0.0);
    }

    @Test
    void averageConnectionQueueSizeShouldCountEachConnectionThreadOnce() throws Exception {
        // Given
        ServerConnectionRegistryImpl connectionRegistry = getConnectionRegistry();
        ServerConnectionThread connection1 = mock(ServerConnectionThread.class);
        when(connection1.getQueueSize()).thenReturn(1);
        connectionRegistry.registerConnection(connection1, new byte[] { 1, 1 });
        connectionRegistry.registerConnection(connection1, new byte[] { 1, 2 });

        ServerConnectionThread connection2 = mock(ServerConnectionThread.class);
        when(connection2.getQueueSize()).thenReturn(4);
        connectionRegistry.registerConnection(connection2, new byte[] { 2, 1 });

        // A proxy that is not a connection thread (like the one registered with the original DCID) has no queue of its own, so it should not be counted
        connectionRegistry.registerConnection(mock(InitialPacketFilterProxy.class), new byte[] { 3, 1 });

        // When
        double average = server.getAverageConnectionQueueSize();

        // Then
        assertThat(average).isEqualTo(2.5);
    }

    @Test
    void computingAverageConnectionQueueSizeShouldDetermineMaxConnectionQueueSize() throws Exception {
        // Given
        ServerConnectionRegistryImpl connectionRegistry = getConnectionRegistry();
        ServerConnectionThread connection1 = mock(ServerConnectionThread.class);
        when(connection1.getQueueSize()).thenReturn(1);
        connectionRegistry.registerConnection(connection1, new byte[] { 1, 1 });
        ServerConnectionThread connection2 = mock(ServerConnectionThread.class);
        when(connection2.getQueueSize()).thenReturn(4);
        connectionRegistry.registerConnection(connection2, new byte[] { 2, 1 });
        assertThat(server.getMaxConnectionQueueSize()).isEqualTo(0);

        // When
        server.getAverageConnectionQueueSize();

        // Then
        assertThat(server.getMaxConnectionQueueSize()).isEqualTo(4);
    }

    @Test
    void maxConnectionQueueSizeShouldNotDecreaseWhenQueuesShrink() throws Exception {
        // Given
        ServerConnectionRegistryImpl connectionRegistry = getConnectionRegistry();
        ServerConnectionThread connection = mock(ServerConnectionThread.class);
        when(connection.getQueueSize()).thenReturn(3, 1);
        connectionRegistry.registerConnection(connection, new byte[] { 1, 1 });
        server.getAverageConnectionQueueSize();

        // When
        server.getAverageConnectionQueueSize();

        // Then
        assertThat(server.getMaxConnectionQueueSize()).isEqualTo(3);
    }

    @Test
    void maxConnectionQueueSizeShouldBeRetainedWhenThereAreNoConnectionsAnymore() throws Exception {
        // Given
        ServerConnectionRegistryImpl connectionRegistry = getConnectionRegistry();
        ServerConnectionThread connection = mock(ServerConnectionThread.class);
        when(connection.getQueueSize()).thenReturn(3);
        connectionRegistry.registerConnection(connection, new byte[] { 1, 1 });
        server.getAverageConnectionQueueSize();

        // When
        connectionRegistry.deregisterConnectionId(new byte[] { 1, 1 });
        server.getAverageConnectionQueueSize();

        // Then
        assertThat(server.getMaxConnectionQueueSize()).isEqualTo(3);
    }
    //endregion

    //region average datagram handler queue size
    @Test
    void averageDatagramHandlerQueueSizeShouldOnlyCountConnectionsThatHaveADatagramHandlerQueue() throws Exception {
        // Given
        ServerConnectionRegistryImpl connectionRegistry = getConnectionRegistry();
        ServerConnectionThread connection1 = mock(ServerConnectionThread.class);
        when(connection1.getDatagramHandlerQueueSize()).thenReturn(OptionalInt.of(1));
        connectionRegistry.registerConnection(connection1, new byte[] { 1, 1 });
        ServerConnectionThread connection2 = mock(ServerConnectionThread.class);
        when(connection2.getDatagramHandlerQueueSize()).thenReturn(OptionalInt.of(4));
        connectionRegistry.registerConnection(connection2, new byte[] { 2, 1 });
        ServerConnectionThread connectionWithoutDatagramHandlerQueue = mock(ServerConnectionThread.class);
        when(connectionWithoutDatagramHandlerQueue.getDatagramHandlerQueueSize()).thenReturn(OptionalInt.empty());
        connectionRegistry.registerConnection(connectionWithoutDatagramHandlerQueue, new byte[] { 3, 1 });

        // When
        double average = server.getAverageDatagramHandlerQueueSize();

        // Then
        assertThat(average).isEqualTo(2.5);
    }

    @Test
    void computingAverageDatagramHandlerQueueSizeShouldDetermineMaxDatagramHandlerQueueSize() throws Exception {
        // Given
        ServerConnectionRegistryImpl connectionRegistry = getConnectionRegistry();
        ServerConnectionThread connection1 = mock(ServerConnectionThread.class);
        when(connection1.getDatagramHandlerQueueSize()).thenReturn(OptionalInt.of(1));
        connectionRegistry.registerConnection(connection1, new byte[] { 1, 1 });
        ServerConnectionThread connection2 = mock(ServerConnectionThread.class);
        when(connection2.getDatagramHandlerQueueSize()).thenReturn(OptionalInt.of(4));
        connectionRegistry.registerConnection(connection2, new byte[] { 2, 1 });
        assertThat(server.getMaxDatagramHandlerQueueSize()).isEqualTo(0);

        // When
        server.getAverageDatagramHandlerQueueSize();

        // Then
        assertThat(server.getMaxDatagramHandlerQueueSize()).isEqualTo(4);
        assertThat(server.getMaxConnectionQueueSize()).isEqualTo(0);
    }
    //endregion

    //region helper methods
    private ServerConnectionRegistryImpl getConnectionRegistry() throws Exception {
        return (ServerConnectionRegistryImpl) new FieldReader(server, server.getClass().getDeclaredField("connectionRegistry")).read();
    }

    private ByteBuffer toByteBuffer(String hexData) {
        return ByteBuffer.wrap(ByteUtils.hexToBytes(hexData.replace(" ", "")));
    }

    private ConnectionCreator installMockConnectionCreator() throws Exception {
        ConnectionCreator connectionCreator = mock(ConnectionCreator.class);
        FieldSetter.setField(server, server.getClass().getDeclaredField("connectionCreator"), connectionCreator);
        return connectionCreator;
    }

    private ByteBuffer createLongHeaderPacket(int version, byte[] dcid) {
        ByteBuffer buffer = ByteBuffer.allocate(1200);
        buffer.put((byte) 0b1100_0000);
        buffer.putInt(version);
        buffer.put((byte) dcid.length);
        buffer.put(dcid);
        buffer.put((byte) 0);  // source connection id length
        return buffer;
    }

    private RawPacket createPacket(ByteBuffer buffer) {
        DatagramPacket datagram = new DatagramPacket(buffer.array(), 0, buffer.limit(), new InetSocketAddress(InetAddress.getLoopbackAddress(), 38675));
        RawPacket packet = new RawPacket(datagram, Instant.now(), null);
        return packet;
    }

    private static List<String> getActiveThreadNames() {
        ThreadGroup mainGroup = Thread.currentThread().getThreadGroup();
        Thread[] threads = new Thread[2 * mainGroup.activeCount()];
        int count = mainGroup.enumerate(threads);
        return Arrays.stream(threads)
                .limit(count)
                .map(Thread::getName)
                .collect(Collectors.toList());
    }
    //endregion
}