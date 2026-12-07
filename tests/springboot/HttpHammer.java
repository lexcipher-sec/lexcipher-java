import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Zero-dependency HTTP concurrency hammer for CI smoke tests (runs inside eclipse-temurin:21-jre
 * with no extra container image or Alpine CDN access).
 *
 * Usage: java -cp /app HttpHammer <url> <threads> <durationSec>
 */
public final class HttpHammer {
    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("Usage: HttpHammer <url> <threads> <durationSec>");
            System.exit(2);
        }
        URI uri = URI.create(args[0]);
        int threads = Integer.parseInt(args[1]);
        int seconds = Integer.parseInt(args[2]);

        HttpClient client = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(5))
                .build();
        HttpRequest req = HttpRequest.newBuilder(uri)
                .timeout(Duration.ofSeconds(10))
                .GET()
                .build();

        long start = System.nanoTime();
        long deadline = start + seconds * 1_000_000_000L;
        AtomicLong ok = new AtomicLong();
        AtomicLong err = new AtomicLong();

        ExecutorService pool = Executors.newFixedThreadPool(threads);
        List<Future<?>> futures = new ArrayList<>(threads);
        for (int i = 0; i < threads; i++) {
            futures.add(pool.submit(() -> {
                while (System.nanoTime() < deadline) {
                    try {
                        HttpResponse<Void> resp = client.send(req, HttpResponse.BodyHandlers.discarding());
                        if (resp.statusCode() == 200) {
                            ok.incrementAndGet();
                        } else {
                            err.incrementAndGet();
                        }
                    } catch (Throwable t) {
                        err.incrementAndGet();
                    }
                }
            }));
        }
        for (Future<?> f : futures) f.get();
        pool.shutdownNow();

        long elapsedMs = (System.nanoTime() - start) / 1_000_000L;
        System.out.printf("OK=%d ERR=%d ELAPSED_MS=%d%n", ok.get(), err.get(), elapsedMs);
        if (err.get() > 0 || ok.get() == 0) System.exit(1);
    }
}
