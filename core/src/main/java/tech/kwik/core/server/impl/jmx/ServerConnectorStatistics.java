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
package tech.kwik.core.server.impl.jmx;

import tech.kwik.core.receive.Receiver;
import tech.kwik.core.server.ServerConnectorStatisticsMBean;

import java.util.function.DoubleSupplier;
import java.util.function.IntSupplier;

public class ServerConnectorStatistics implements ServerConnectorStatisticsMBean {

    private final Receiver receiver;
    private final IntSupplier connectionDroppedPacketsCount;
    private final DoubleSupplier averageConnectionReceiveQueueSize;
    private final IntSupplier maxConnectionReceiveQueueSize;
    private final IntSupplier connectionCreationQueueSize;
    private final IntSupplier connectionCreationDroppedPacketsCount;
    private final IntSupplier connectionCount;
    private final IntSupplier refusedConnectionsCount;
    private final IntSupplier droppedDatagramFramesCount;
    private final DoubleSupplier averageDatagramHandlerQueueSize;
    private final IntSupplier maxDatagramHandlerQueueSize;

    public ServerConnectorStatistics(Receiver receiver, IntSupplier connectionDroppedPacketsCount,
                                     DoubleSupplier averageConnectionReceiveQueueSize, IntSupplier maxConnectionReceiveQueueSize,
                                     IntSupplier connectionCreationQueueSize, IntSupplier connectionCreationDroppedPacketsCount,
                                     IntSupplier connectionCount, IntSupplier refusedConnectionsCount,
                                     IntSupplier droppedDatagramFramesCount, DoubleSupplier averageDatagramHandlerQueueSize,
                                     IntSupplier maxDatagramHandlerQueueSize) {
        this.receiver = receiver;
        this.connectionDroppedPacketsCount = connectionDroppedPacketsCount;
        this.averageConnectionReceiveQueueSize = averageConnectionReceiveQueueSize;
        this.maxConnectionReceiveQueueSize = maxConnectionReceiveQueueSize;
        this.connectionCreationQueueSize = connectionCreationQueueSize;
        this.connectionCreationDroppedPacketsCount = connectionCreationDroppedPacketsCount;
        this.connectionCount = connectionCount;
        this.refusedConnectionsCount = refusedConnectionsCount;
        this.droppedDatagramFramesCount = droppedDatagramFramesCount;
        this.averageDatagramHandlerQueueSize = averageDatagramHandlerQueueSize;
        this.maxDatagramHandlerQueueSize = maxDatagramHandlerQueueSize;
    }

    @Override
    public int getDroppedPacketsCount() {
        return receiver.getDroppedPacketsCount();
    }

    @Override
    public int getReceiveQueueSize() {
        return receiver.getQueueSize();
    }

    @Override
    public int getConnectionDroppedPacketsCount() {
        return connectionDroppedPacketsCount.getAsInt();
    }

    @Override
    public double getAverageConnectionReceiveQueueSize() {
        return averageConnectionReceiveQueueSize.getAsDouble();
    }

    @Override
    public int getMaxConnectionReceiveQueueSize() {
        return maxConnectionReceiveQueueSize.getAsInt();
    }

    @Override
    public int getConnectionCreationQueueSize() {
        return connectionCreationQueueSize.getAsInt();
    }

    @Override
    public int getConnectionCreationDroppedPacketsCount() {
        return connectionCreationDroppedPacketsCount.getAsInt();
    }

    @Override
    public int getConnectionCount() {
        return connectionCount.getAsInt();
    }

    @Override
    public int getRefusedConnectionsCount() {
        return refusedConnectionsCount.getAsInt();
    }

    @Override
    public int getDroppedDatagramFramesCount() {
        return droppedDatagramFramesCount.getAsInt();
    }

    @Override
    public double getAverageDatagramHandlerQueueSize() {
        return averageDatagramHandlerQueueSize.getAsDouble();
    }

    @Override
    public int getMaxDatagramHandlerQueueSize() {
        return maxDatagramHandlerQueueSize.getAsInt();
    }
}
