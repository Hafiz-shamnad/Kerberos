import javax.crypto.SecretKey;
import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Swaps a ticket-granting ticket for a ticket to one service. */
public class TicketGrantingServer {
    private final SecretKey tgsKey;
    private final Clock clock;
    private final Authenticator.Checker checker;
    private final Map<String, SecretKey> serviceKeys = new ConcurrentHashMap<>();

    public TicketGrantingServer(SecretKey tgsKey, Clock clock) {
        this.tgsKey = tgsKey;
        this.clock = clock;
        this.checker = new Authenticator.Checker(clock);
    }

    /** Returns the new service's key, which only this server and the service know. */
    public SecretKey register(String serviceName) {
        SecretKey key = CryptoUtil.newKey();
        if (serviceKeys.putIfAbsent(serviceName, key) != null) throw new IllegalArgumentException("That service name is taken");
        return key;
    }

    Messages.TicketReply issue(Messages.TicketRequest request) {
        Ticket tgt = Ticket.open(tgsKey, Protocol.TGT, Protocol.TGS, request.tgt, clock);
        Authenticator proof = checker.check(tgt.sessionKey, Protocol.TICKET_REQUEST, tgt.client, request.service, request.authenticator);
        SecretKey serviceKey = serviceKeys.get(request.service);
        if (serviceKey == null) throw new SecurityException("Unknown service");

        // A service ticket never outlives the login it came from
        Instant now = clock.instant(), end = now.plus(Protocol.SERVICE_TICKET_LIFE);
        Ticket ticket = new Ticket(tgt.client, request.service, CryptoUtil.newKey(), now, end.isBefore(tgt.expires) ? end : tgt.expires);
        return new Messages.TicketReply(ticket.seal(serviceKey, Protocol.SERVICE_TICKET), Credentials.seal(tgt.sessionKey, Protocol.TICKET_REPLY, ticket, proof.id));
    }
}
