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

import tech.kwik.core.common.PnSpace;
import tech.kwik.core.frame.AckFrame;
import tech.kwik.core.frame.QuicFrame;
import tech.kwik.core.frame.Range;
import tech.kwik.core.impl.Version;
import tech.kwik.core.packet.QuicPacket;
import tech.kwik.core.recovery.RecoveryStatusProvider;
import tech.kwik.core.recovery.RttProvider;
import tech.kwik.core.send.Sender;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.*;


/**
 * Listens for received packets and generates ack frames for them.
 */
public class AckGenerator {

    private static final long MIN_TIME_BETWEEN_CLEANUPS_MS = 10;
    private static final int MAINTAINED_STATE_SIZE_THRESHOLD = 100;
    private static final int MAX_RANGES_TO_KEEP = 490;
    // The number of most recent ranges of a sent ack that are kept exactly; older ranges are summarized into one range
    // (see summarizeRanges).
    private static final int EXACT_RANGES_PER_SENT_ACK = 8;

    private final Clock clock;
    private final Version quicVersion = Version.getDefault();
    private final PnSpace pnSpace;
    private final Sender sender;
    private final RttProvider rttProvider;
    private List<Range> rangesToAcknowledge = new ArrayList<>();
    private boolean newPacketsToAcknowledge;
    private Instant newPacketsToAcknowlegdeSince;
    // The (summarized) ranges of the acks sent, by the packet number of the packet they were sent in.
    private NavigableMap<Long, List<Range>> ackSentWithPacket = new TreeMap<>();
    private int acksNotSend = 0;
    private volatile Instant lastAckRangesCleanup;
    private final RecoveryStatusProvider recoveryStatusProvider;
    private final int largeAckSentLogThreshold;
    private final int largeRangesToAcknowledgeThreshold;
    private final int maxRangesToKeep;

    public AckGenerator(PnSpace pnSpace, Sender sender, RttProvider rttProvider, RecoveryStatusProvider recoveryStatusProvider) {
        this(Clock.systemUTC(), pnSpace, sender, rttProvider, recoveryStatusProvider, MAINTAINED_STATE_SIZE_THRESHOLD, MAX_RANGES_TO_KEEP);
    }

    public AckGenerator(Clock clock, PnSpace pnSpace, Sender sender, RttProvider rttProvider, RecoveryStatusProvider recoveryStatusProvider) {
        this(clock, pnSpace, sender, rttProvider, recoveryStatusProvider, MAINTAINED_STATE_SIZE_THRESHOLD, MAX_RANGES_TO_KEEP);
    }

    AckGenerator(Clock clock, PnSpace pnSpace, Sender sender, RttProvider rttProvider, RecoveryStatusProvider recoveryStatusProvider, int largeMaintainedStateThreshold, int maxRangesToKeep) {
        this.maxRangesToKeep = maxRangesToKeep;
        this.clock = clock;
        this.pnSpace = pnSpace;
        this.sender = sender;
        this.rttProvider = rttProvider;
        this.largeAckSentLogThreshold = largeMaintainedStateThreshold;
        this.largeRangesToAcknowledgeThreshold = largeMaintainedStateThreshold;
        lastAckRangesCleanup = clock.instant();
        this.recoveryStatusProvider = recoveryStatusProvider;
    }

    public synchronized boolean hasAckToSend() {
        return !rangesToAcknowledge.isEmpty();
    }

    public synchronized boolean hasNewAckToSend() {
        return newPacketsToAcknowledge;
    }

    public synchronized void packetReceived(QuicPacket packet) {
        if (packet.canBeAcked()) {
            Range.extendRangeList(rangesToAcknowledge, packet.getPacketNumber());
            limitRanges(maxRangesToKeep);
            if (packet.isAckEliciting()) {
                newPacketsToAcknowledge = true;
                if (newPacketsToAcknowlegdeSince == null) {
                    newPacketsToAcknowlegdeSince = clock.instant();
                }
                if (pnSpace != PnSpace.App) {
                    sender.sendAck(pnSpace, 0);
                }
                else {
                    // https://tools.ietf.org/html/draft-ietf-quic-transport-29#section-13.2.2
                    // "A receiver SHOULD send an ACK frame after receiving at least two ack-eliciting packets."
                    int ackFrequency = 2;

                    acksNotSend++;
                    if (acksNotSend >= ackFrequency) {
                        sender.sendAck(pnSpace, 0);
                        acksNotSend = 0;
                    }
                    else {
                        // Default max ack delay is 25, use 20 to give some slack for timing issues
                        sender.sendAck(pnSpace, 20);
                    }
                }
            }
        }
    }

    /**
     * Process a received AckFrame. If the received ack refers to a (sent) packet that contained acks, it confirms
     * those sent acks are received by the peer so they don't have to be sent ever again.
     *
     * @param receivedAck
     */
    public synchronized void process(QuicFrame receivedAck) {
        // Find max packet number that had an ack sent with it...
        Optional<Long> largestWithAck = findLargest((AckFrame) receivedAck);

        if (largestWithAck.isPresent()) {
            // ... and for that max pn, all packets that where acked by it don't need to be acked again.
            List<Range> latestAcknowledgedAckRanges = ackSentWithPacket.get(largestWithAck.get());
            removeAcknowlegdedRanges(rangesToAcknowledge, latestAcknowledgedAckRanges);

            // And for all earlier sent packets (smaller packet numbers), the sent ack's can be discarded because
            // their ranges are a subset of the ones from the latestAcknowledgedAck and thus are now implicitly acked.
            removeAndBefore(largestWithAck.get());

            lastAckRangesCleanup = clock.instant();
        }
    }

    /**
     * Finds the largest packet number acknowledged by the given ack that is a packet in which an ack was sent.
     * Looks up whole ranges instead of individual packet numbers, so the cost does not depend on the size of the
     * acknowledged ranges.
     * @param receivedAck
     * @return
     */
    private Optional<Long> findLargest(AckFrame receivedAck) {
        if (ackSentWithPacket.isEmpty()) {
            return Optional.empty();
        }

        long min = ackSentWithPacket.firstKey();
        long max = ackSentWithPacket.lastKey();
        // Ranges are sorted in descending order, so the first range containing a key contains the largest one.
        for (Range range : receivedAck.getAcknowledgedRanges()) {
            if (range.getSmallest() > max) {
                continue;
            }
            if (range.getLargest() < min) {
                break;
            }
            // Find the largest key in the map that is below (or equal) range end
            Long largestKeyInRange = ackSentWithPacket.floorKey(range.getLargest());
            // If this is actually in the range, the largest has been found. If not, continue with smaller ranges.
            if (largestKeyInRange != null && largestKeyInRange >= range.getSmallest()) {
                return Optional.of(largestKeyInRange);
            }
        }
        return Optional.empty();
    }

    /**
     * Remove data about acks sent for all (ack-carrying) packet with packet number equal or smaller than the given packet number.
     * @param packetNumber
     */
    private void removeAndBefore(Long packetNumber) {
        ackSentWithPacket.headMap(packetNumber + 1).clear();
    }

    /**
     * Removes the ranges acked by the given ack from the ranges list.
     * If ranges are not equal but overlap, the range from the list will be replaced by a range that does not contain
     * the common elements, except for the special case when the range list contains the ack range without any of the
     * range bounds to match, because this would lead to more ranges in the list, thus making the ack frame larger and
     * more complex. For example, when the list contains 9..3 and the ack contains 7..5, the list will stay unchanged
     * and not be modified to the longer list 9..8, 4..3.
     * @param rangesToAcknowledge  the list of ranges to remove from; sorted in descending order (largest first)
     * @param acknowledgedRanges   the list of ranges to remove; sorted in descending order (largest first)
     */
    void removeAcknowlegdedRanges(List<Range> rangesToAcknowledge, List<Range> acknowledgedRanges) {
        if (rangesToAcknowledge.isEmpty()) {
            return;
        }

        ListIterator<Range> rangeListIterator = rangesToAcknowledge.listIterator();
        Range currentListRange = rangeListIterator.next();

        for (Range currentAckRange : acknowledgedRanges) {
            while (currentListRange.greaterThan(currentAckRange)) {
                if (rangeListIterator.hasNext()) {
                    currentListRange = rangeListIterator.next();
                }
                else {
                    return;
                }
            }
            // Process all list ranges that overlap the ack range: there can be more than one, because older ranges of
            // a sent ack are summarized (see summarizeRanges).
            while (!currentListRange.lessThan(currentAckRange)) {
                if (currentAckRange.contains(currentListRange)) {  // Contains includes equals.
                    rangeListIterator.remove();
                }
                else if (currentListRange.properlyContains(currentAckRange)) {
                    // Would lead to splitting current range => ignore
                    break;
                }
                else {
                    // Overlap: replace current with diff
                    Range remainder = currentListRange.subtract(currentAckRange);
                    rangeListIterator.set(remainder);
                    if (remainder.lessThan(currentAckRange)) {
                        // Remainder is below the ack range, so it might overlap with the next ack range
                        currentListRange = remainder;
                        break;
                    }
                }
                if (rangeListIterator.hasNext()) {
                    currentListRange = rangeListIterator.next();
                }
                else {
                    return;
                }
            }
        }
    }

    /**
     * Generate an AckFrame that will be sent in a packet with the given packet number.
     * @param packetNumber
     * @return
     */
    public synchronized Optional<AckFrame> generateAckForPacket(long packetNumber) {
        Optional<AckFrame> ackFrame = generateAck();
        if (ackFrame.isPresent()) {
            registerAckSendWithPacket(ackFrame.get(), packetNumber);
        }
        return ackFrame;
    }

    public synchronized Optional<AckFrame> generateAck() {
        int delay = 0;
        // https://tools.ietf.org/html/draft-ietf-quic-transport-34#section-13.2.1
        // "An endpoint MUST acknowledge all ack-eliciting Initial and Handshake packets immediately"
        if (newPacketsToAcknowlegdeSince != null && pnSpace == PnSpace.App) {
            delay = (int) Duration.between(newPacketsToAcknowlegdeSince, clock.instant()).toMillis();
            if (delay < 0) {
                // WTF. This should be impossible, but it sometimes happen in the interop tests. Maybe related to docker?
                delay = 0;
            }
        }
        if (!rangesToAcknowledge.isEmpty()) {
            // Range list must not be modified during frame initialization (guaranteed by this method being sync'd)
            AckFrame ackFrame = new AckFrame(quicVersion, this.rangesToAcknowledge, delay);
            // The ack frame contains as many (most recent) ranges as fit; the remaining (older) ranges is of no use.
            limitRanges(ackFrame.getAcknowledgedRanges().size());
            return Optional.of(ackFrame);
        }
        else {
            return Optional.empty();
        }
    }

    /**
     * Limits the number of ranges to acknowledge by discarding the oldest ranges (the ones with the smallest packet
     * numbers), as these are the least useful for the peer.
     * @param maxRanges  the maximum number of ranges to keep
     */
    private void limitRanges(int maxRanges) {
        // https://www.rfc-editor.org/rfc/rfc9000.html#section-13.2.3
        // "A receiver limits the number of ACK Ranges (...) it remembers and sends in ACK frames, both to limit the
        //  size of ACK frames and to avoid resource exhaustion."
        // "A receiver can discard unacknowledged ACK Ranges to limit ACK frame size, at the cost of increased
        //  retransmissions from the sender."
        // Ranges that cannot be included in an ack frame are of no use (because the peer will declare older packets as
        // lost anyway).
        // Without a limit, a peer that skips packet numbers (and does not acknowledge the acks it receives) could
        // make the range list grow without bound.

        // The range list is sorted in descending order, so the oldest ranges are at the end.
        if (rangesToAcknowledge.size() > maxRanges) {
            rangesToAcknowledge.subList(maxRanges, rangesToAcknowledge.size()).clear();
        }
    }

    public synchronized void registerAckSendWithPacket(AckFrame ackFrame, long packetNumber) {
        List<Range> ranges = summarizeRanges(ackFrame.getAcknowledgedRanges());
        ackSentWithPacket.put(packetNumber, ranges);
        newPacketsToAcknowledge = false;
        newPacketsToAcknowlegdeSince = null;
        acksNotSend = 0;
    }

    /**
     * Returns the ranges of a sent ack in the form in which they are kept until the ack is acknowledged: the most recent
     * EXACT_RANGES_PER_SENT_ACK ranges unchanged and all older ranges summarized into one range that runs from the
     * smallest to the largest packet number of these older ranges.
     * The ranges kept are only used to remove the ranges from rangesToAcknowledge when the ack is acknowledged, never
     * to generate an ack frame (that would acknowledge packets that were never received). For that purpose, it is not
     * necessary to keep track of the exact gaps between older ranges, because these gaps will (in practice) not be
     * filled: packets are not reordered that much. If it happens anyway, the late packet is removed from the
     * rangesToAcknowledge when the ack is acknowledged, without having been acknowledged itself, so the peer might
     * consider it lost; it most likely did so already, as the packet arrived so late.
     * @param ackRanges  the ranges of the ack frame, sorted in descending order
     * @return  the ranges to keep, sorted in descending order
     */
    static List<Range> summarizeRanges(List<Range> ackRanges) {
        if (ackRanges.size() <= EXACT_RANGES_PER_SENT_ACK + 1) {
            return ackRanges;
        }
        List<Range> summarized = new ArrayList<>(EXACT_RANGES_PER_SENT_ACK + 1);
        summarized.addAll(ackRanges.subList(0, EXACT_RANGES_PER_SENT_ACK));
        long largest = ackRanges.get(EXACT_RANGES_PER_SENT_ACK).getLargest();
        long smallest = ackRanges.get(ackRanges.size() - 1).getSmallest();
        summarized.add(new Range(smallest, largest));
        return summarized;
    }

    public boolean wantsAckFromPeer() {
        // https://www.rfc-editor.org/rfc/rfc9000.html#section-13.2.4
        // "A receiver that sends only non-ack-eliciting packets, such as ACK frames, might not receive an acknowledgment
        //  for a long period of time. This could cause the receiver to maintain state for a large number of ACK frames
        //  for a long period of time, and ACK frames it sends could be unnecessarily large. In such a case, a receiver
        //  could send a PING or other small ack-eliciting frame occasionally, such as once per round trip, to elicit
        //  an ACK from the peer."
        if (! recoveryStatusProvider.waitingForAcknowledgement() && largeMaintainedState()) {
            long timeSinceLastCleanup = Duration.between(lastAckRangesCleanup, clock.instant()).toMillis();
            if (timeSinceLastCleanup > MIN_TIME_BETWEEN_CLEANUPS_MS) {  // Condition for cases when rtt is very small
                int rtt = rttProvider.getSmoothedRtt();
                if (timeSinceLastCleanup > rtt) {  // Don't bother if peer has recently sent an ack (triggering a cleanup)
                    if (Duration.between(sender.lastAckElicitingSent(), clock.instant()).toMillis() > 1.5 * rtt) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private boolean largeMaintainedState() {
        return ackSentWithPacket.size() > largeAckSentLogThreshold || rangesToAcknowledge.size() > largeRangesToAcknowledgeThreshold;
    }
}

