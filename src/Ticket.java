import javax.crypto.SecretKey;
import java.time.Clock;
import java.time.Instant;

/** What a server learns when it opens a ticket. The client carries the sealed form and can't read it. */
final class Ticket {
    final String client;
    final String service;
    final SecretKey sessionKey;
    final Instant issued;
    final Instant expires;

    Ticket(String client, String service, SecretKey sessionKey, Instant issued, Instant expires) {
        this.client = client;
        this.service = service;
        this.sessionKey = sessionKey;
        this.issued = issued;
        this.expires = expires;
    }

    byte[] seal(SecretKey serverKey, String purpose) {
        return CryptoUtil.seal(serverKey, purpose, client, service, CryptoUtil.toText(sessionKey), issued.toString(), expires.toString());
    }

    /** Opens a ticket meant for this server, and refuses it if it has expired. */
    static Ticket open(SecretKey serverKey, String purpose, String service, byte[] sealed, Clock clock) {
        String[] f = CryptoUtil.open(serverKey, purpose, sealed);
        Ticket ticket = new Ticket(f[0], f[1], CryptoUtil.fromText(f[2]), Instant.parse(f[3]), Instant.parse(f[4]));
        if (!ticket.service.equals(service)) throw new SecurityException("The " + purpose + " is for a different service");
        if (!clock.instant().isBefore(ticket.expires)) throw new SecurityException("The " + purpose + " has expired");
        if (ticket.issued.isAfter(clock.instant().plus(Protocol.CLOCK_SKEW))) throw new SecurityException("The " + purpose + " is not valid yet");
        return ticket;
    }
}
