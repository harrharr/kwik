/*
 * Copyright © 2024, 2025, 2026 Peter Doornbosch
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
package tech.kwik.core.packet;

import tech.kwik.core.common.EncryptionLevel;
import tech.kwik.core.crypto.ConnectionSecrets;
import tech.kwik.core.frame.PingFrame;
import tech.kwik.core.impl.InvalidPacketException;
import tech.kwik.core.impl.Role;
import tech.kwik.core.impl.TestUtils;
import tech.kwik.core.impl.Version;
import tech.kwik.core.impl.VersionHolder;
import tech.kwik.core.log.Logger;
import tech.kwik.core.test.ByteUtils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

class ClientRolePacketParserTest {

    private PacketParser parser;
    private PacketFilter processor;
    private byte[] originalDestinationConnectionId;

    @BeforeEach
    void initObjectUnderTest() throws Exception {
        Logger logger = mock(Logger.class);
        VersionHolder version = new VersionHolder(Version.QUIC_version_1);
        originalDestinationConnectionId = new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
        ConnectionSecrets connectionSecrets = new ConnectionSecrets(version, Role.Client, null, logger);
        connectionSecrets.computeInitialKeys(originalDestinationConnectionId);
        processor = mock(PacketFilter.class);
        parser = new ClientRolePacketParser(connectionSecrets, version, 0, originalDestinationConnectionId, processor, null, logger);
    }

    @Test
    void parsingValidVersionNegotiationPacketShouldSucceed() throws Exception {
        QuicPacket packet = parser.parsePacket(ByteBuffer.wrap(ByteUtils.hexToBytes("ff00000000040a0b0c0d040f0e0d0cff000018")));
        assertThat(packet).isInstanceOf(VersionNegotiationPacket.class);
    }

    @Test
    void parseEmptyPacket() throws Exception {
        assertThatThrownBy(
                () -> parser.parsePacket(ByteBuffer.wrap(new byte[0]))
        ).isInstanceOf(InvalidPacketException.class);
    }

    @Test
    void parseLongHeaderPacketWithInvalidHeader1() throws Exception {
        assertThatThrownBy(
                () -> parser.parsePacket(ByteBuffer.wrap(new byte[] { (byte) 0xc0, 0x00}))
        ).isInstanceOf(InvalidPacketException.class);
    }

    @Test
    void parseLongHeaderPacketWithInvalidHeader2() throws Exception {
        assertThatThrownBy(
                () -> parser.parsePacket(ByteBuffer.wrap(new byte[] { (byte) 0xc0, 0x00, 0x00, 0x00 }))
        ).isInstanceOf(InvalidPacketException.class);
    }

    @Test
    void parseShortHeaderPacketWithInvalidHeader() throws Exception {
        assertThatThrownBy(
                () -> parser.parsePacket(ByteBuffer.wrap(new byte[] { (byte) 0x40 }))
        ).isInstanceOf(InvalidPacketException.class);
    }

    @Test
    void clientParsingZeroRttPacketShouldThrow() throws Exception {
        assertThatThrownBy(() ->
                parser.parsePacket(ByteBuffer.wrap(new byte[] { (byte) 0b11010001, 0x00, 0x00, 0x00, 0x01, 0, 0, 17, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 }))
        ).isInstanceOf(InvalidPacketException.class);
    }

    // region coalesced packets
    @Test
    void whenFirstPacketInDatagramCannotBeDecryptedBecauseOfMissingKeysRemainingPacketsShouldBeProcessed() throws Exception {
        // Given
        byte[] serverConnectionId = { 0x0a, 0x0a, 0x0a, 0x0a };
        byte[] clientConnectionId = { 0x0c, 0x0c, 0x0c, 0x0c };
        // Client has no handshake keys (yet), so this packet cannot be decrypted (whatever keys are used to protect it)
        HandshakePacket handshakePacket = new HandshakePacket(Version.QUIC_version_1, serverConnectionId, clientConnectionId, new PingFrame());
        handshakePacket.setPacketNumber(0);
        byte[] handshakePacketBytes = handshakePacket.generatePacketBytes(TestUtils.createKeys());

        ConnectionSecrets serverSecrets = new ConnectionSecrets(new VersionHolder(Version.QUIC_version_1), Role.Server, null, mock(Logger.class));
        serverSecrets.computeInitialKeys(originalDestinationConnectionId);
        InitialPacket initialPacket = new InitialPacket(Version.QUIC_version_1, serverConnectionId, clientConnectionId, null, new PingFrame());
        initialPacket.setPacketNumber(0);
        byte[] initialPacketBytes = initialPacket.generatePacketBytes(serverSecrets.getOwnAead(EncryptionLevel.Initial));

        ByteBuffer datagram = ByteBuffer.allocate(handshakePacketBytes.length + initialPacketBytes.length);
        datagram.put(handshakePacketBytes);
        datagram.put(initialPacketBytes);
        datagram.flip();

        // When
        parser.parseAndProcessPackets(datagram, new PacketMetaData(Instant.now(), new InetSocketAddress(4433), 0, datagram.limit()));

        // Then
        // https://www.rfc-editor.org/rfc/rfc9000.html#section-12.2
        // "For example, if decryption fails (because the keys are not available or for any other reason), the receiver
        //  MAY either discard or buffer the packet for later processing and MUST attempt to process the remaining packets."
        verify(processor).processPacket(argThat(packet -> packet instanceof InitialPacket), any(PacketMetaData.class));
    }
    // endregion
}
