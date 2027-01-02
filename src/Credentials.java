import javax.crypto.SecretKey;
import java.time.Instant;

/** What the client keeps: a ticket it can't read, and the session key that goes with it. */
final class Credentials {
    final String client;
    final String service;
    final byte[] ticket;
    final SecretKey sessionKey;
    final Instant expires;

    private Credentials(String client, String service, byte[] ticket, SecretKey sessionKey, Instant expires) {
        this.client = client;
        this.service = service;
        this.ticket = ticket;
        this.sessionKey = sessionKey;
        this.expires = expires;
    }

    /** The server's side: seals the session key for the client, along with the id of the request it answers. */
    static byte[] seal(SecretKey key, String purpose, Ticket ticket, String requestId) {
        return CryptoUtil.seal(key, purpose, requestId, ticket.service, CryptoUtil.toText(ticket.sessionKey), ticket.expires.toString());
    }

    /** The client's side: accepts only the answer to the request it just made. */
    static Credentials open(SecretKey key, String purpose, Authenticator request, Messages.TicketReply reply) {
        String[] f = CryptoUtil.open(key, purpose, reply.forClient);
        if (!f[0].equals(request.id)) throw new SecurityException("The " + purpose + " answers a different request");
        if (!f[1].equals(request.service)) throw new SecurityException("The " + purpose + " is for a different service");
        return new Credentials(request.client, f[1], reply.ticket, CryptoUtil.fromText(f[2]), Instant.parse(f[3]));
    }
}
