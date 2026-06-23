package com.dpi.engine;

import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Bounded, thread-safe queue for passing PacketJobs between pipeline stages.
 * Equivalent to the C++ TSQueue template.
 */
public class TSQueue<T> {

    private final LinkedBlockingQueue<T> queue;
    private final AtomicBoolean          shutdown = new AtomicBoolean(false);

    public TSQueue(int capacity) {
        queue = new LinkedBlockingQueue<>(capacity);
    }

    /** Blocking push - waits if full and fails loudly if the queue is already closed. */
    public void push(T item) {
        if (shutdown.get()) {
            throw new IllegalStateException("Cannot push to a shutdown queue");
        }
        try {
            while (!shutdown.get()) {
                if (queue.offer(item, 100, TimeUnit.MILLISECONDS)) return;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while pushing to queue", e);
        }
        throw new IllegalStateException("Queue was shutdown before the item could be queued");
    }

    /** Timed pop - returns null on timeout or shutdown */
    public T pop(long timeoutMs) {
        try {
            return queue.poll(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
    }

    /** Close the queue to producers. Consumers may continue draining queued items. */
    public void shutdown() {
        shutdown.set(true);
    }

    public boolean isShutdown() { return shutdown.get(); }
    public int     size()       { return queue.size(); }
    public boolean isEmpty()    { return queue.isEmpty(); }
}
