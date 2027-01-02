import javax.crypto.SecretKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Base64;

/**
 * A fresh proof that the sender knows a key. A ticket can be copied, so showing one isn't enough:
 * it has to come with one of these, made moments ago and never seen before.
 */
final class Authenticator {
    final String client;
    final String service;
    final Instant time;
    /** Random, and repeated in the reply, so that an old reply can't be passed off as the answer. */
    final String id;

    private Authenticator(String client, String service, Instant time, String id) {
        this.client = client;
        this.service = service;
        this.time = time;
        this.id = id;
    }

    static Authenticator create(String client, String service, Clock clock) {
        return new Authenticator(client, service, clock.instant(), Base64.getEncoder().encodeToString(CryptoUtil.random(16)));
    }

    byte[] seal(SecretKey key, String purpose) {
        return CryptoUtil.seal(key, purpose, client, service, time.toString(), id);
    }

    /** Checks authenticators for one server, and remembers them for as long as they could be used again. */
    static final class Checker {
        private final Clock clock;
        private final Map<String, Instant> seen = new HashMap<>();

        Checker(Clock clock) {
            this.clock = clock;
        }

        synchronized Authenticator check(SecretKey key, String purpose, String client, String service, byte[] sealed) {
            String[] f = CryptoUtil.open(key, purpose, sealed);
            Authenticator proof = new Authenticator(f[0], f[1], Instant.parse(f[2]), f[3]);
            if (!proof.client.equals(client)) throw new SecurityException("The " + purpose + " names a different user");
            if (!proof.service.equals(service)) throw new SecurityException("The " + purpose + " names a different service");

            Instant now = clock.instant();
            if (tooFar(proof.time, now)) throw new SecurityException("The " + purpose + " is too old, or a clock is wrong");
            seen.values().removeIf(time -> tooFar(time, now));  // these would be refused for their age anyway
            if (seen.putIfAbsent(proof.id, proof.time) != null) throw new SecurityException("The " + purpose + " was already used");
            return proof;
        }

        synchronized int remembered() {
            return seen.size();
        }

        private static boolean tooFar(Instant time, Instant now) {
            return Duration.between(time, now).abs().compareTo(Protocol.CLOCK_SKEW) > 0;
        }
    }
}
