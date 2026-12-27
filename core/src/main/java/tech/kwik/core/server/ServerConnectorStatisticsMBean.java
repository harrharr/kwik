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
package tech.kwik.core.server;

/**
 * JMX management interface exposing server connector statistics.
 */
public interface ServerConnectorStatisticsMBean {

    /**
     * @return the number of received packets that were dropped because the shared server receive queue was full
     */
    int getDroppedPacketsCount();

    /**
     * @return the number of received packets currently in the shared server receive queue, waiting to be processed
     */
    int getReceiveQueueSize();

    /**
     * @return the total number of received packets, over all connections, that were dropped because the receive queue
     * of the connection was full
     */
    int getConnectionDroppedPacketsCount();

    /**
     * @return the average number of received packets waiting in the receive queue of a connection, over all current
     * connections
     */
    double getAverageConnectionReceiveQueueSize();

    /**
     * @return the high water mark of the number of received packets waiting in the receive queue of a single
     * connection; queue sizes are only sampled when {@link #getAverageConnectionReceiveQueueSize()} is read
     */
    int getMaxConnectionReceiveQueueSize();

    /**
     * @return the number of received packets that do not belong to an existing connection (such as initial packets),
     * currently waiting to be processed (i.e. have a connection created or not)
     */
    int getConnectionCreationQueueSize();

    /**
     * @return the number of received packets that do not belong to an existing connection (such as initial packets),
     * that were dropped because the connection creation queue was full
     */
    int getConnectionCreationDroppedPacketsCount();

    /**
     * @return the current number of connections, including connections that are still closing or draining
     */
    int getConnectionCount();

    /**
     * @return the number of new connections that were refused (with a CONNECTION_REFUSED error) because the maximum
     * number of connections was reached; refusals while the server is not accepting new connections (e.g. because it
     * is closing) are not counted
     */
    int getRefusedConnectionsCount();

    /**
     * @return the total number of received (RFC 9221) datagram frames, over all connections, that were dropped because
     * the datagram handler of the connection could not accept them (e.g. because its queue was full)
     */
    int getDroppedDatagramFramesCount();

    /**
     * @return the average number of received (RFC 9221) datagram frames waiting to be handled by the datagram handler
     * of a connection, over all current connections that use the default datagram handler executor
     */
    double getAverageDatagramHandlerQueueSize();

    /**
     * @return the high water mark of the number of received (RFC 9221) datagram frames waiting to be handled by the
     * datagram handler of a single connection; queue sizes are only sampled when
     * {@link #getAverageDatagramHandlerQueueSize()} is read
     */
    int getMaxDatagramHandlerQueueSize();
}
