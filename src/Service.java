import javax.crypto.SecretKey;
import java.time.Clock;

/** Lets people in by opening their ticket. It never asks the other servers, and never sees a password. */
public class Service {
    private final String name;
    private final SecretKey key;
    private final Clock clock;
    private final Authenticator.Checker checker;

    public Service(String name, SecretKey key, Clock clock) {
        this.name = name;
        this.key = key;
        this.clock = clock;
        this.checker = new Authenticator.Checker(clock);
    }

    /** Returns proof that this service could open the ticket, so the client knows it isn't talking to an impostor. */
    byte[] accept(Messages.ServiceRequest request) {
        Ticket ticket = Ticket.open(key, Protocol.SERVICE_TICKET, name, request.ticket, clock);
        Authenticator proof = checker.check(ticket.sessionKey, Protocol.SERVICE_REQUEST, ticket.client, name, request.authenticator);
        return CryptoUtil.seal(ticket.sessionKey, Protocol.SERVICE_REPLY, proof.id);
    }
}
