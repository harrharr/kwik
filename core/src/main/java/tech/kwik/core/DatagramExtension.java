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
package tech.kwik.core;

import java.util.concurrent.ExecutorService;
import java.util.function.Consumer;

/**
 * Datagram extension as specified by RFC 9221 "An Unreliable Datagram Extension to QUIC".
 * https://www.rfc-editor.org/rfc/rfc9221.html#name-datagram-frame-types
 */
public interface DatagramExtension {

    /**
     * Returns whether the local endpoint can send datagrams (which includes whether the peer can receive them).
     * @return
     */
    boolean canSendDatagram();

    /**
     * Returns whether the local endpoint can receive datagrams (irrespective of whether the peer can send them).
     * @return
     */
    boolean canReceiveDatagram();

    /**
     * Returns whether the datagram extension is enabled for this connection, which means that the peer has indicated
     * support for the datagram extension and the local endpoint has enabled it ("can send", "can receive").
     * @return
     */
    boolean isDatagramExtensionEnabled();

    /**
     * Set the handler that will be called when a datagram is received.
     * The handler is called on a separate thread, but the same thread is used for all handler invocations, so handling
     * of datagrams is serialized.
     * Received datagrams wait in a queue with limited capacity until the handler processes them; when the queue is
     * full (because the handler cannot keep up), newly received datagrams are dropped.
     * @param handler
     */
    void setDatagramHandler(Consumer<byte[]> handler);

    /**
     * Set the handler that will be called when a datagram is received.
     * The handler is called on the provided executor.
     * When the executor rejects the task (e.g. because its queue is full), the received datagram is dropped.
     * Received datagrams are not flow controlled, so a peer can send them faster than the handler processes them. Use
     * an executor with a bounded queue (e.g. a {@link java.util.concurrent.ThreadPoolExecutor} with a bounded
     * {@link java.util.concurrent.BlockingQueue}); with an unbounded queue, such as the one used by
     * {@link java.util.concurrent.Executors#newSingleThreadExecutor()}, datagrams that are waiting to be handled can
     * use an unlimited amount of memory.
     * @param handler
     * @param callbackExecutor
     */
    void setDatagramHandler(Consumer<byte[]> handler, ExecutorService callbackExecutor);

    /**
     * The maximum size of the data that can be sent in a single datagram.
     * @return
     */
    int maxDatagramDataSize();

    /**
     * Send a datagram.
     * @param data
     * @throws IllegalArgumentException if the data size exceeds the maximum datagram data size.
     */
    void sendDatagram(byte[] data);
}
