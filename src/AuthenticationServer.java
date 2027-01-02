import javax.crypto.SecretKey;
import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Knows a key for each user, made from their password. It never sees a password during a login. */
public class AuthenticationServer {
    private final SecretKey tgsKey;
    private final Clock clock;
    private final Authenticator.Checker checker;
    private final Map<String, SecretKey> users = new ConcurrentHashMap<>();
    private final SecretKey nobody = CryptoUtil.newKey();

    public AuthenticationServer(SecretKey tgsKey, Clock clock) {
        this.tgsKey = tgsKey;
        this.clock = clock;
        this.checker = new Authenticator.Checker(clock);
    }

    /** Creating an account is the only time the password is here, and only its key is kept. */
    public void register(String username, char[] password) {
        if (users.putIfAbsent(username, CryptoUtil.keyFromPassword(username, password)) != null) throw new IllegalArgumentException("That username is taken");
    }

    Messages.TicketReply login(Messages.LoginRequest request) {
        // An unknown user gets a key nobody has, so both mistakes take the same path and give the same answer
        SecretKey userKey = users.getOrDefault(request.username, nobody);
        try {
            CryptoUtil.open(userKey, Protocol.LOGIN, request.authenticator);
        } catch (SecurityException e) {
            throw new SecurityException("Wrong username or password");
        }
        Authenticator proof = checker.check(userKey, Protocol.LOGIN, request.username, Protocol.TGS, request.authenticator);

        Instant now = clock.instant();
        Ticket tgt = new Ticket(request.username, Protocol.TGS, CryptoUtil.newKey(), now, now.plus(Protocol.TGT_LIFE));
        return new Messages.TicketReply(tgt.seal(tgsKey, Protocol.TGT), Credentials.seal(userKey, Protocol.LOGIN_REPLY, tgt, proof.id));
    }
}
