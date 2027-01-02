import javax.crypto.SecretKey;
import java.time.Clock;

/** One user's side. The password is used once, to make a key, and is never sent. */
public class Client {
    private final Clock clock;
    private Credentials tgt;

    public Client(Clock clock) {
        this.clock = clock;
    }

    /** Step 1: prove who you are, and get a ticket-granting ticket. */
    public void login(AuthenticationServer server, String username, char[] password) {
        SecretKey userKey = CryptoUtil.keyFromPassword(username, password);
        Authenticator proof = Authenticator.create(username, Protocol.TGS, clock);
        Messages.TicketReply reply = server.login(new Messages.LoginRequest(username, proof.seal(userKey, Protocol.LOGIN)));
        tgt = Credentials.open(userKey, Protocol.LOGIN_REPLY, proof, reply);
    }

    /** Step 2: swap it for a ticket to one service. This works for any number of services, with no password. */
    Credentials ticketFor(TicketGrantingServer server, String service) {
        if (tgt == null) throw new IllegalStateException("Log in first");
        Authenticator proof = Authenticator.create(tgt.client, service, clock);
        Messages.TicketReply reply = server.issue(new Messages.TicketRequest(tgt.ticket, service, proof.seal(tgt.sessionKey, Protocol.TICKET_REQUEST)));
        return Credentials.open(tgt.sessionKey, Protocol.TICKET_REPLY, proof, reply);
    }

    /** Step 3: use the service, and check that it is the real one. */
    void use(Service service, Credentials ticket) {
        Authenticator proof = Authenticator.create(ticket.client, ticket.service, clock);
        byte[] reply = service.accept(new Messages.ServiceRequest(ticket.ticket, proof.seal(ticket.sessionKey, Protocol.SERVICE_REQUEST)));
        if (!CryptoUtil.open(ticket.sessionKey, Protocol.SERVICE_REPLY, reply)[0].equals(proof.id)) throw new SecurityException("The service reply answers a different request");
    }

    Credentials tgt() {
        return tgt;
    }
}
