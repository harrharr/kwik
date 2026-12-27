/*
 * Copyright © 2019, 2020, 2021, 2022, 2023, 2024, 2025, 2026 Peter Doornbosch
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
package tech.kwik.core.ack;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import tech.kwik.core.common.EncryptionLevel;
import tech.kwik.core.common.PnSpace;
import tech.kwik.core.frame.AckFrame;
import tech.kwik.core.frame.Range;
import tech.kwik.core.impl.MockPacket;
import tech.kwik.core.impl.Version;
import tech.kwik.core.packet.RetryPacket;
import tech.kwik.core.packet.VersionNegotiationPacket;
import tech.kwik.core.recovery.RecoveryStatusProvider;
import tech.kwik.core.recovery.RttProvider;
import tech.kwik.core.send.Sender;
import tech.kwik.core.test.FieldReader;
import tech.kwik.core.test.TestClock;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;

class AckGeneratorTest {

    private TestClock clock;
    private AckGenerator ackGenerator;
    private Sender sender;
    private RttProvider rttProvider;
    private RecoveryStatusProvider recoveryStatusProvider;

    @BeforeEach
    void initObjectUnderTest() {
        clock = new TestClock();
        sender = mock(Sender.class);
        rttProvider = mock(RttProvider.class);
        recoveryStatusProvider = mock(RecoveryStatusProvider.class);
        ackGenerator = new AckGenerator(clock, PnSpace.App, sender, rttProvider, recoveryStatusProvider, 2, 490);
    }

    @Test
    void newGeneratorDoesNotGenerateAck() {
        assertThat(ackGenerator.hasAckToSend()).isEqualTo(false);
    }

    @Test
    void receivingPacketLeadsToSingleAck() {
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial));
        assertThat(ackGenerator.hasAckToSend()).isEqualTo(true);

        AckFrame ack = ackGenerator.generateAckForPacket(0).get();

        assertThat(ack.getLargestAcknowledged()).isEqualTo(0);
        assertThat(ack.getAckedPacketNumbers(0, Long.MAX_VALUE)).containsOnly(0L);
    }

    @Test
    void receivingMultipleConsequetivePacketLeadsToRangeAck() {
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial));
        ackGenerator.packetReceived(new MockPacket(1, 83, EncryptionLevel.Initial));
        ackGenerator.packetReceived(new MockPacket(2, 83, EncryptionLevel.Initial));

        assertThat(ackGenerator.hasAckToSend()).isEqualTo(true);

        AckFrame ack = ackGenerator.generateAckForPacket(0).get();

        assertThat(ack.getLargestAcknowledged()).isEqualTo(2);
        assertThat(ack.getAckedPacketNumbers(0, Long.MAX_VALUE)).containsOnly(0L, 1L, 2L);
    }

    @Test
    void afterReceivingMorePacketsOldAcksRemain() {
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial));
        ackGenerator.packetReceived(new MockPacket(1, 83, EncryptionLevel.Initial));

        AckFrame ack1 = ackGenerator.generateAckForPacket(1).get();
        assertThat(ack1.getAckedPacketNumbers(0, Long.MAX_VALUE)).containsOnly(0L, 1L);

        ackGenerator.packetReceived(new MockPacket(3, 83, EncryptionLevel.Initial));
        ackGenerator.packetReceived(new MockPacket(5, 83, EncryptionLevel.Initial));
        ackGenerator.packetReceived(new MockPacket(6, 83, EncryptionLevel.Initial));

        AckFrame ack2 = ackGenerator.generateAckForPacket(1).get();

        assertThat(ack2.getLargestAcknowledged()).isEqualTo(6);
        assertThat(ack2.getAckedPacketNumbers(0, Long.MAX_VALUE)).containsOnly(0L, 1L, 3L, 5L, 6L);
    }

    @Test
    void afterProcessingReceivedAckForAllSentAcksThereAreNoAcksToSend() {
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial));
        ackGenerator.packetReceived(new MockPacket(1, 83, EncryptionLevel.Initial));

        AckFrame ack1 = ackGenerator.generateAckForPacket(1).get();
        assertThat(ack1.getAckedPacketNumbers(0, Long.MAX_VALUE)).containsOnly(0L, 1L);

        ackGenerator.process(new AckFrame(1));

        assertThat(ackGenerator.hasAckToSend()).isEqualTo(false);
    }

    @Test
    void afterProcessingReceivedAckAcknowledgedAcksAreRemoved() {
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial));
        ackGenerator.packetReceived(new MockPacket(1, 83, EncryptionLevel.Initial));

        AckFrame ack1 = ackGenerator.generateAckForPacket(6).get();
        assertThat(ack1.getAckedPacketNumbers(0, Long.MAX_VALUE)).containsOnly(0L, 1L);

        ackGenerator.process(new AckFrame(6));  // This acks the ack sent in packet 6 -> ack1
        ackGenerator.packetReceived(new MockPacket(2, 83, EncryptionLevel.Initial));

        assertThat(ackGenerator.hasAckToSend()).isEqualTo(true);

        AckFrame ack2 = ackGenerator.generateAckForPacket(2).get();
        assertThat(ack2.getAckedPacketNumbers(0, Long.MAX_VALUE)).containsOnly(2L);
    }

    @Test
    @Timeout(value = 1, unit = TimeUnit.SECONDS, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void receivedAckWithEnormousRangeShouldBeProcessedEfficiently() {
        // Given
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial));
        ackGenerator.packetReceived(new MockPacket(1, 83, EncryptionLevel.Initial));
        ackGenerator.generateAckForPacket(9);

        // When
        ackGenerator.process(new AckFrame(new Range(0L, (long) Integer.MAX_VALUE * 1000)));

        // Then
        assertThat(ackGenerator.hasAckToSend()).isEqualTo(false);
    }

    @Test
    void receivingVersionNegotiationPacketDoesNotLeadToAck() {
        ackGenerator.packetReceived(new VersionNegotiationPacket());

        assertThat(ackGenerator.hasAckToSend()).isEqualTo(false);
    }

    @Test
    void receivingRetryPacketDoesNotLeadToAck() {
        ackGenerator.packetReceived(new RetryPacket(Version.getDefault()));

        assertThat(ackGenerator.hasAckToSend()).isEqualTo(false);
    }

    @Test
    void afterSendingAckThereIsNoNewAckToSend() throws Exception {
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial));
        assertThat(ackGenerator.hasNewAckToSend()).isEqualTo(true);

        AckFrame ack = ackGenerator.generateAckForPacket(0).get();

        assertThat(ackGenerator.hasNewAckToSend()).isEqualTo(false);
    }

    @Test
    void ifTheNotAcknowledgedPacketIsAckOnlyThereIsNowAckNewToSend() throws Exception {
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial, new AckFrame()));
        assertThat(ackGenerator.hasNewAckToSend()).isEqualTo(false);
    }

    @Test
    void ifAckIsDelayedTheDelayFieldIsSet() throws Exception {
        // Given
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial));

        // When
        clock.fastForward(10);

        // Then
        AckFrame ackFrame = ackGenerator.generateAckForPacket(13).get();
        assertThat(ackFrame.getAckDelay()).isGreaterThanOrEqualTo(10);
    }

    @Test
    void ifAckIsDelayedThenDelayFieldIsOnlySetForFirstAck() throws Exception {
        // Given
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.Initial));

        // When
        clock.fastForward(10);

        // Then
        AckFrame firstAckFrame = ackGenerator.generateAckForPacket(13).get();
        AckFrame secondAckFrame = ackGenerator.generateAckForPacket(14).get();
        assertThat(secondAckFrame.getAckDelay()).isEqualTo(0);
    }

    @Test
    void ifAcksAreDelayedThenAckDelayShouldBeBasedOnOldestAck() throws Exception {
        // Given
        ackGenerator.packetReceived(new MockPacket(1, 83, EncryptionLevel.Initial));

        // When
        clock.fastForward(10);
        ackGenerator.packetReceived(new MockPacket(2, 83, EncryptionLevel.Initial));
        clock.fastForward(10);

        // Then
        Optional<AckFrame> ack = ackGenerator.generateAckForPacket(13);
        assertThat(ack.get().getAckDelay())
                .isGreaterThanOrEqualTo(20)
                .isLessThanOrEqualTo(25);
    }

    @Test
    void oneRttAcksAreGeneratedForEverySecondPacket() {
        // Given
        ackGenerator.packetReceived(new MockPacket(1, 83, EncryptionLevel.App));

        // Then
        verify(sender, times(1)).sendAck(PnSpace.App, 20);
        clearInvocations(sender);

        // And When
        ackGenerator.packetReceived(new MockPacket(2, 83, EncryptionLevel.App));
        // Then
        verify(sender, timeout(1)).sendAck(PnSpace.App, 0);
    }

    //region removeAcknowlegdedRanges
    @Test
    void removeOneExactlyMatchingAcknowlegdedRange() {
        // Given
        ArrayList<Range> ackedRanges = new ArrayList<>(List.of(range(15, 19), range(7, 10), range(1, 4)));
        AckFrame ackFrame = new AckFrame(range(7, 10));

        // When
        ackGenerator.removeAcknowlegdedRanges(ackedRanges, ackFrame.getAcknowledgedRanges());

        // Then
        assertThat(ackedRanges).containsExactly(range(15, 19), range(1, 4));
    }

    @Test
    void removeMultipleExactlyMatchingAcknowlegdedRanges() {
        // Given
        ArrayList<Range> ackedRanges = new ArrayList<>(List.of(range(27, 36), range(25, 25), range(15, 19), range(7, 10), range(1, 4)));
        AckFrame ackFrame = new AckFrame(List.of(range(25, 25), range(15, 19)));

        // When
        ackGenerator.removeAcknowlegdedRanges(ackedRanges, ackFrame.getAcknowledgedRanges());

        // Then
        assertThat(ackedRanges).containsExactly(range(27, 36), range(7, 10), range(1, 4));
    }

    @Test
    void doNotRemoveNotMatchingAcknowlegdedRange() {
        // Given
        ArrayList<Range> ackedRanges = new ArrayList<>(List.of(range(25, 29), range(15, 19), range(7, 10), range(1, 4)));
        // Overlapping
        AckFrame ackFrame = new AckFrame(List.of(range(21, 23), range(15, 19)));

        // When
        ackGenerator.removeAcknowlegdedRanges(ackedRanges, ackFrame.getAcknowledgedRanges());

        // Then
        assertThat(ackedRanges).containsExactly(range(25, 29), range(7, 10), range(1, 4));
    }

    @Test
    void removeOnePartlyMatchingAcknowlegdedRange1() {
        // Given
        ArrayList<Range> ackedRanges = new ArrayList<>(List.of(range(15, 19), range(7, 10), range(1, 4)));
        // Overlapping
        AckFrame ackFrame = new AckFrame(range(7, 11));

        // When
        ackGenerator.removeAcknowlegdedRanges(ackedRanges, ackFrame.getAcknowledgedRanges());

        // Then
        assertThat(ackedRanges).containsExactly(range(15, 19), range(1, 4));
    }

    @Test
    void removeOnePartlyMatchingAcknowlegdedRange2() {
        // Given
        ArrayList<Range> ackedRanges = new ArrayList<>(List.of(range(15, 19), range(7, 10), range(1, 4)));
        // Overlapping
        AckFrame ackFrame = new AckFrame(range(7, 9));

        // When
        ackGenerator.removeAcknowlegdedRanges(ackedRanges, ackFrame.getAcknowledgedRanges());

        // Then
        assertThat(ackedRanges).containsExactly(range(15, 19), range(10), range(1, 4));
    }

    @Test
    void removeOnePartlyMatchingAcknowlegdedRange3() {
        // Given
        ArrayList<Range> ackedRanges = new ArrayList<>(List.of(range(15, 19), range(7, 10), range(1, 4)));
        // Overlapping
        AckFrame ackFrame = new AckFrame(range(6, 9));

        // When
        ackGenerator.removeAcknowlegdedRanges(ackedRanges, ackFrame.getAcknowledgedRanges());

        // Then
        assertThat(ackedRanges).containsExactly(range(15, 19), range(10), range(1, 4));
    }

    @Test
    void removeOnePartlyMatchingAcknowlegdedRange4() {
        // Given
        ArrayList<Range> ackedRanges = new ArrayList<>(List.of(range(15, 19), range(7, 10), range(1, 4)));
        // Overlapping
        AckFrame ackFrame = new AckFrame(range(5, 10));

        // When
        ackGenerator.removeAcknowlegdedRanges(ackedRanges, ackFrame.getAcknowledgedRanges());

        // Then
        assertThat(ackedRanges).containsExactly(range(15, 19), range(1, 4));
    }

    @Test
    void removeOnePartlyMatchingAcknowlegdedRange5() {
        // Given
        ArrayList<Range> ackedRanges = new ArrayList<>(List.of(range(15, 19), range(7, 10), range(1, 4)));
        // Overlapping
        AckFrame ackFrame = new AckFrame(range(2, 6));

        // When
        ackGenerator.removeAcknowlegdedRanges(ackedRanges, ackFrame.getAcknowledgedRanges());

        // Then
        assertThat(ackedRanges).containsExactly(range(15, 19), range(7, 10), range(1));
    }

    @Test
    void removeOnePartlyMatchingAcknowlegdedRange6() {
        // Given
        ArrayList<Range> ackedRanges = new ArrayList<>(List.of(range(17, 20), range(11, 14)));
        // Overlapping
        AckFrame ackFrame = new AckFrame(List.of(range(13, 16), range(9, 11)));

        // When
        ackGenerator.removeAcknowlegdedRanges(ackedRanges, ackFrame.getAcknowledgedRanges());

        // Then
        assertThat(ackedRanges).containsExactly(range(17, 20), range(12));
    }

    @Test
    void removeMultipleRangesThatAreContainedInOneAcknowledgedRange() {
        // Given
        ArrayList<Range> ackedRanges = new ArrayList<>(List.of(range(15, 19), range(11, 12), range(7, 8), range(1, 4)));
        AckFrame ackFrame = new AckFrame(range(1, 12));

        // When
        ackGenerator.removeAcknowlegdedRanges(ackedRanges, ackFrame.getAcknowledgedRanges());

        // Then
        assertThat(ackedRanges).containsExactly(range(15, 19));
    }
    //endregion

    //region wants ack from peer
    @Test
    void shouldWantAckWhenTimeSinceLastCleanupWasLongEnoughInThePast() {
        // Given
        setupLargeAckState(LargeAckState.RANGES);
        when(rttProvider.getSmoothedRtt()).thenReturn(20);
        Instant start = clock.instant();
        when(sender.lastAckElicitingSent()).thenReturn(start);
        clock.fastForward(100);

        // When
        ackGenerator.process(new AckFrame(1));
        clock.fastForward(21);

        // Then
        assertThat(ackGenerator.wantsAckFromPeer()).isTrue();
    }

    @Test
    void whenTimeSinceLastCleanupSmallerThenRtt() {
        // Given
        setupLargeAckState(LargeAckState.RANGES);
        when(rttProvider.getSmoothedRtt()).thenReturn(20);
        Instant start = clock.instant();
        when(sender.lastAckElicitingSent()).thenReturn(start);
        clock.fastForward(100);

        // When
        ackGenerator.process(new AckFrame(1));
        clock.fastForward(19);

        // Then
        assertThat(ackGenerator.wantsAckFromPeer()).isFalse();
    }

    @Test
    void whenTimeSinceLastCleanupGreaterThenTinyRttButLessThenMinDuration() {
        // Given
        setupLargeAckState(LargeAckState.RANGES);
        when(rttProvider.getSmoothedRtt()).thenReturn(3);
        Instant start = clock.instant();
        when(sender.lastAckElicitingSent()).thenReturn(start);
        clock.fastForward(100);

        // When
        ackGenerator.process(new AckFrame(1));
        clock.fastForward(9);

        // Then
        assertThat(ackGenerator.wantsAckFromPeer()).isFalse();
    }

    @Test
    void shouldWantAckWhenLastAckElicitingSentOlderThanThreshold() {
        // Given
        setupLargeAckState(LargeAckState.RANGES);
        when(rttProvider.getSmoothedRtt()).thenReturn(20);
        Instant start = clock.instant();
        when(sender.lastAckElicitingSent()).thenReturn(start);

        ackGenerator.process(new AckFrame(1));

        // When
        clock.fastForward(31);

        // Then
        assertThat(ackGenerator.wantsAckFromPeer()).isTrue();
    }

    @Test
    void wantsAckReturnsFalseWhenLastAckElicitingSentTooRecent() {
        // Given
        setupLargeAckState(LargeAckState.RANGES);
        when(rttProvider.getSmoothedRtt()).thenReturn(20);
        Instant start = clock.instant();
        when(sender.lastAckElicitingSent()).thenReturn(start);

        ackGenerator.process(new AckFrame(1));

        clock.fastForward(30);

        // Then
        assertThat(ackGenerator.wantsAckFromPeer()).isFalse();
    }

    @Test
    void wantsAckReturnsFalseWhenStateIsNotLargeEnough() {
        // Given: only one received packet and one ack sent — state below threshold after cleanup
        ackGenerator.packetReceived(new MockPacket(5, 83, EncryptionLevel.App));
        ackGenerator.generateAckForPacket(1);
        when(rttProvider.getSmoothedRtt()).thenReturn(20);
        Instant start = clock.instant();
        when(sender.lastAckElicitingSent()).thenReturn(start);
        ackGenerator.process(new AckFrame(1));
        clock.fastForward(31);

        // Then
        assertThat(ackGenerator.wantsAckFromPeer()).isFalse();
    }

    @Test
    void wantsAckReturnsTrueWhenAckSentLogIsLargeEvenWithOnlyOneRange() {
        // Given: one range in rangesToAcknowledge (not large), but three entries in the ack-sent log (large)
        setupLargeAckState(LargeAckState.ACK_SENT_LOG);
        when(rttProvider.getSmoothedRtt()).thenReturn(20);
        Instant start = clock.instant();
        when(sender.lastAckElicitingSent()).thenReturn(start);
        ackGenerator.process(new AckFrame(1));

        // When
        clock.fastForward(31);

        // Then
        assertThat(ackGenerator.wantsAckFromPeer()).isTrue();
    }
    //endregion

    //region maintained state limits
    @Test
    void numberOfRangesToAcknowledgeShouldNotGrowIndefinitely() throws Exception {
        // Given
        // A peer that skips packet numbers creates a new range with each packet; as long as it does not acknowledge
        // the acks it receives, no range is ever removed.
        receivePacketsWithGaps(0, 1_000);
        int rangesAfterFirstPackets = rangesToAcknowledge().size();

        // When
        receivePacketsWithGaps(1_000, 1_000);

        // Then
        assertThat(rangesToAcknowledge().size()).isEqualTo(rangesAfterFirstPackets);
    }

    @Test
    void whenRangeListIsLargeAckShouldOnlyCoverMostRecentPartOfIt() throws Exception {
        // Given
        int packetCount = 1000;
        // Keep more ranges than fit in an ack frame (which is approximately 490)
        ackGenerator = new AckGenerator(clock, PnSpace.App, sender, rttProvider, recoveryStatusProvider, 100, packetCount);
        receivePacketsWithGaps(0, packetCount);
        assertThat(rangesToAcknowledge()).hasSize(packetCount);

        // When
        AckFrame ack = ackGenerator.generateAckForPacket(0).get();

        // Then
        assertThat(ack.getAcknowledgedRanges().size()).isLessThan(packetCount);
        List<Long> ackedPacketNumbers = ack.getAckedPacketNumbers(0, Long.MAX_VALUE).collect(Collectors.toList());
        assertThat(ackedPacketNumbers).contains(2L * (packetCount - 1));  // Most recent packet
        assertThat(ackedPacketNumbers).doesNotContain(0L);                // Oldest packet
    }

    @Test
    void rangesThatDoNotFitInAckShouldBeDiscarded() throws Exception {
        // Given
        int packetCount = 1000;
        // Keep more ranges than fit in an ack frame (which is approximately 490)
        ackGenerator = new AckGenerator(clock, PnSpace.App, sender, rttProvider, recoveryStatusProvider, 100, packetCount);
        receivePacketsWithGaps(0, packetCount);
        assertThat(rangesToAcknowledge()).hasSize(packetCount);

        // When
        AckFrame ack = ackGenerator.generateAckForPacket(0).get();

        // Then
        assertThat(ack.getAcknowledgedRanges().size()).isLessThan(packetCount);
        assertThat(rangesToAcknowledge()).isEqualTo(ack.getAcknowledgedRanges());
    }

    @Test
    void largeAckShouldBeKeptWithMostRecentRangesExactAndOlderRangesSummarized() throws Exception {
        // Given
        receivePacketsWithGaps(0, 1000);  // So that the ack contains the maximum number of ranges

        // When
        AckFrame ack = ackGenerator.generateAckForPacket(0).get();

        // Then
        List<Range> ackRanges = ack.getAcknowledgedRanges();
        List<Range> keptRanges = ackSentWithPacket().get(0L);
        assertThat(keptRanges).hasSize(9);
        assertThat(keptRanges.subList(0, 8)).isEqualTo(ackRanges.subList(0, 8));
        assertThat(keptRanges.get(8)).isEqualTo(new Range(ackRanges.get(ackRanges.size() - 1).getSmallest(), ackRanges.get(8).getLargest()));
    }

    @Test
    void smallAckShouldBeKeptUnchanged() throws Exception {
        // Given
        receivePacketsWithGaps(0, 9);

        // When
        AckFrame ack = ackGenerator.generateAckForPacket(0).get();

        // Then
        assertThat(ackSentWithPacket().get(0L)).isEqualTo(ack.getAcknowledgedRanges());
    }

    @Test
    void whenSummarizedAckIsAcknowledgedAllItsRangesShouldBeRemoved() throws Exception {
        // Given
        receivePacketsWithGaps(0, 1000);  // So that the ack contains the maximum number of ranges
        ackGenerator.generateAckForPacket(0);

        // When
        ackGenerator.process(new AckFrame(0));

        // Then
        assertThat(ackGenerator.hasAckToSend()).isFalse();
    }
    //endregion

    //region summarizeRanges
    @Test
    void singleRangeShouldNotBeSummarized() {
        // Given
        List<Range> ranges = List.of(range(3, 9));

        // When
        List<Range> summarized = AckGenerator.summarizeRanges(ranges);

        // Then
        assertThat(summarized).containsExactly(range(3, 9));
    }

    @Test
    void nineRangesShouldNotBeSummarized() {
        // Given
        List<Range> ranges = List.of(range(80, 85), range(70, 75), range(60, 65), range(50, 55), range(40, 45),
                range(30, 35), range(20, 25), range(10, 15), range(0, 5));

        // When
        List<Range> summarized = AckGenerator.summarizeRanges(ranges);

        // Then
        assertThat(summarized).containsExactly(range(80, 85), range(70, 75), range(60, 65), range(50, 55), range(40, 45),
                range(30, 35), range(20, 25), range(10, 15), range(0, 5));
    }

    @Test
    void whenThereAreTenRangesLastTwoShouldBeSummarizedIntoOne() {
        // Given
        List<Range> ranges = List.of(range(90, 95), range(80, 85), range(70, 75), range(60, 65), range(50, 55),
                range(40, 45), range(30, 35), range(20, 25), range(10, 15), range(0, 5));

        // When
        List<Range> summarized = AckGenerator.summarizeRanges(ranges);

        // Then
        assertThat(summarized).containsExactly(range(90, 95), range(80, 85), range(70, 75), range(60, 65), range(50, 55),
                range(40, 45), range(30, 35), range(20, 25), range(0, 15));
    }

    @Test
    void manyRangesShouldBeSummarizedIntoEightExactRangesAndOneRangeCoveringAllOthers() {
        // Given
        List<Range> ranges = List.of(range(200, 210), range(180, 190), range(170, 172), range(150, 160), range(140),
                range(120, 130), range(100, 110), range(90, 95), range(80, 85), range(60, 70), range(40, 41), range(3, 30));

        // When
        List<Range> summarized = AckGenerator.summarizeRanges(ranges);

        // Then
        assertThat(summarized).containsExactly(range(200, 210), range(180, 190), range(170, 172), range(150, 160), range(140),
                range(120, 130), range(100, 110), range(90, 95), range(3, 85));
    }
    //endregion

    //region finding the largest acknowledged packet with ack (via process)
    @Test
    void whenAckRangeContainsMultiplePacketsWithAckLargestShouldBeUsed() throws Exception {
        // Given
        sendAcksInPackets(10, 12, 14, 20);

        // When
        ackGenerator.process(new AckFrame(List.of(range(5, 15))));

        // Then
        assertThat(ackSentWithPacket()).containsOnlyKeys(20L);
    }

    @Test
    void whenLargestAckRangeContainsNoPacketWithAckLowerRangeShouldBeUsed() throws Exception {
        // Given
        sendAcksInPackets(10, 20, 30);

        // When
        ackGenerator.process(new AckFrame(List.of(range(21, 29), range(5, 15))));

        // Then
        assertThat(ackSentWithPacket()).containsOnlyKeys(20L, 30L);
    }

    @Test
    void whenPacketsWithAckAreAllInGapsBetweenAckRangesNothingShouldBeRemoved() throws Exception {
        // Given
        sendAcksInPackets(10, 20);

        // When
        ackGenerator.process(new AckFrame(List.of(range(21, 25), range(11, 19), range(1, 9))));

        // Then
        assertThat(ackSentWithPacket()).containsOnlyKeys(10L, 20L);
    }

    @Test
    void whenAckRangesAreAllBelowSmallestPacketWithAckNothingShouldBeRemoved() throws Exception {
        // Given
        sendAcksInPackets(10, 20);

        // When
        ackGenerator.process(new AckFrame(List.of(range(5, 8), range(1, 3))));

        // Then
        assertThat(ackSentWithPacket()).containsOnlyKeys(10L, 20L);
    }

    @Test
    void whenAckRangesAreAllAboveLargestPacketWithAckNothingShouldBeRemoved() throws Exception {
        // Given
        sendAcksInPackets(10, 20);

        // When
        ackGenerator.process(new AckFrame(List.of(range(30, 40), range(25, 27))));

        // Then
        assertThat(ackSentWithPacket()).containsOnlyKeys(10L, 20L);
    }

    @Test
    void ackRangesAboveLargestPacketWithAckShouldBeSkippedAndLowerRangesUsed() throws Exception {
        // Given
        sendAcksInPackets(10, 20);

        // When
        ackGenerator.process(new AckFrame(List.of(range(30, 40), range(22, 25), range(5, 15))));

        // Then
        assertThat(ackSentWithPacket()).containsOnlyKeys(20L);
    }

    @Test
    @Timeout(value = 1, unit = TimeUnit.SECONDS, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void largeAckRangeWithoutPacketWithAckShouldBeProcessedEfficiently() throws Exception {
        // Given
        long largePacketNumber = (long) Integer.MAX_VALUE * 1000;
        sendAcksInPackets(0, largePacketNumber);

        // When
        ackGenerator.process(new AckFrame(new Range(1L, largePacketNumber - 1)));

        // Then
        assertThat(ackSentWithPacket()).containsOnlyKeys(0L, largePacketNumber);
    }
    //endregion

    //region helpers
    /**
     * Sends an ack in each of the packets with the given packet numbers.
     */
    private void sendAcksInPackets(long... packetNumbers) {
        ackGenerator.packetReceived(new MockPacket(0, 83, EncryptionLevel.App));
        for (long packetNumber : packetNumbers) {
            ackGenerator.generateAckForPacket(packetNumber);
        }
    }

    enum LargeAckState { RANGES, ACK_SENT_LOG }

    /**
     * Receives the given number of packets, skipping one packet number between each two packets, so that each packet
     * forms a range of its own.
     */
    private void receivePacketsWithGaps(int firstPacketIndex, int count) {
        for (int i = firstPacketIndex; i < firstPacketIndex + count; i++) {
            ackGenerator.packetReceived(new MockPacket(2 * i, 83, EncryptionLevel.App));
        }
    }

    @SuppressWarnings("unchecked")
    private Map<Long, List<Range>> ackSentWithPacket() throws Exception {
        return (Map<Long, List<Range>>) new FieldReader(ackGenerator, "ackSentWithPacket").read();
    }

    @SuppressWarnings("unchecked")
    private List<Range> rangesToAcknowledge() throws Exception {
        return (List<Range>) new FieldReader(ackGenerator, "rangesToAcknowledge").read();
    }

    private void setupLargeAckState(LargeAckState type) {
        ackGenerator.packetReceived(new MockPacket(5, 83, EncryptionLevel.App));
        ackGenerator.generateAckForPacket(1);
        if (type == LargeAckState.RANGES) {
            // Non-contiguous packets form separate ranges that remain in rangesToAcknowledge after cleanup,
            // exceeding the largeMaintainedState threshold.
            ackGenerator.packetReceived(new MockPacket(10, 83, EncryptionLevel.App));
            ackGenerator.packetReceived(new MockPacket(20, 83, EncryptionLevel.App));
            ackGenerator.packetReceived(new MockPacket(30, 83, EncryptionLevel.App));
        }
        else {
            // Sending acks for multiple unconfirmed packet numbers fills ackSentWithPacket; after process()
            // clears the first entry, enough remain to exceed the largeMaintainedState threshold.
            ackGenerator.generateAckForPacket(2);
            ackGenerator.generateAckForPacket(3);
            ackGenerator.generateAckForPacket(4);
        }
    }

    private Range range(int from, int to) {
        return new Range(from, to);
    }

    private Range range(int single) {
        return new Range(single, single);
    }
    //endregion
}