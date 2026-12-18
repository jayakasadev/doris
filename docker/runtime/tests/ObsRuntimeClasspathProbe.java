// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

import com.google.common.util.concurrent.MoreExecutors;
import com.sun.net.httpserver.HttpServer;
import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.fs.FileSystem;
import org.apache.hadoop.fs.obs.OBSFileSystem;
import org.apache.hadoop.fs.obs.SemaphoredDelegatingExecutor;

import java.net.InetSocketAddress;
import java.net.URI;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

class ObsRuntimeClasspathProbe {
    private static final String BUCKET = "offline-bucket";

    private static void verifyInitialization() throws Exception {
        HttpServer fixture = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        AtomicInteger bucketRequests = new AtomicInteger();
        fixture.createContext("/", exchange -> {
            try (exchange) {
                String path = exchange.getRequestURI().getPath();
                if (!"HEAD".equals(exchange.getRequestMethod())
                        || !(path.equals("/" + BUCKET) || path.equals("/" + BUCKET + "/"))) {
                    System.err.println("Unexpected fixture request: " + exchange.getRequestMethod() + " " + path);
                    exchange.sendResponseHeaders(405, -1);
                    return;
                }
                bucketRequests.incrementAndGet();
                exchange.getResponseHeaders().set("x-obs-fs-file-interface", "Disabled");
                exchange.sendResponseHeaders(200, -1);
            }
        });
        fixture.start();
        try {
            Configuration conf = new Configuration(false);
            // Require bucket-scoped options to be applied ahead of client creation.
            conf.set("fs.obs.endpoint", "http://127.0.0.1:1");
            conf.set("fs.obs.bucket." + BUCKET + ".endpoint", "http://127.0.0.1:" + fixture.getAddress().getPort());
            conf.set("fs.obs.access.key", "offline-key");
            conf.set("fs.obs.secret.key", "offline-secret");
            conf.setBoolean("fs.obs.connection.ssl.enabled", false);
            conf.setBoolean("fs.obs.authtype.negotiation.enable", false);
            conf.setInt("fs.obs.connection.establish.timeout", 1000);
            conf.setInt("fs.obs.connection.timeout", 1000);
            conf.setInt("fs.obs.attempts.maximum", 1);

            URI uri = URI.create("obs://" + BUCKET);
            try (FileSystem adapter = FileSystem.newInstance(uri, conf)) {
                if (adapter.getClass() != OBSFileSystem.class || !uri.equals(adapter.getUri())) {
                    throw new AssertionError("Unexpected OBS provider or bucket URI: " + adapter);
                }
                if (bucketRequests.get() != 2) {
                    throw new AssertionError("Expected two bucket HEAD requests; got " + bucketRequests.get());
                }
                System.out.println("OBS initialization completed through the two loopback bucket checks");
            }
        } finally {
            fixture.stop(0);
        }
    }

    private static void expectInterruptedFuture(String overload, Supplier<Future<?>> submit) throws Exception {
        Thread.currentThread().interrupt();
        Future<?> result;
        try {
            result = submit.get();
            if (!Thread.currentThread().isInterrupted()) {
                throw new AssertionError(overload + " lost the interrupt flag");
            }
        } finally {
            Thread.interrupted();
        }
        if (!result.isDone() || result.isCancelled()) {
            throw new AssertionError(overload + " did not return a completed failed future");
        }
        try {
            result.get(1, TimeUnit.SECONDS);
            throw new AssertionError(overload + " unexpectedly succeeded");
        } catch (ExecutionException error) {
            if (!(error.getCause() instanceof InterruptedException)) {
                throw error;
            }
        }
    }

    private static void verifyInterruptedSubmissions() throws Exception {
        var executor = new SemaphoredDelegatingExecutor(MoreExecutors.newDirectExecutorService(), 1, false);
        try {
            Runnable unexpected = () -> {
                throw new AssertionError("Interrupted submission reached the delegate");
            };
            expectInterruptedFuture("Callable", () -> executor.submit(() -> {
                unexpected.run();
                return null;
            }));
            expectInterruptedFuture("Runnable and result", () -> executor.submit(unexpected, "unused"));
            expectInterruptedFuture("Runnable", () -> executor.submit(unexpected));
            System.out.println("All three interrupted submissions returned failed futures and retained the interrupt flag");
        } finally {
            executor.shutdownNow();
        }
    }

    public static void main(String[] args) throws Exception {
        switch (args[0]) {
            case "initialize" -> verifyInitialization();
            case "interrupt" -> verifyInterruptedSubmissions();
            default -> throw new IllegalArgumentException("Expected initialize or interrupt");
        }
    }
}
