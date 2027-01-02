import javax.crypto.SecretKey;
import java.time.Clock;

/** Runs a whole login, then tries to cheat. */
public class Main {
    public static void main(String[] args) {
        Clock clock = Clock.systemUTC();
        SecretKey tgsKey = CryptoUtil.newKey();
        AuthenticationServer as = new AuthenticationServer(tgsKey, clock);
        TicketGrantingServer tgs = new TicketGrantingServer(tgsKey, clock);
        as.register("user1", "password123".toCharArray());
        Service service = new Service("service1", tgs.register("service1"), clock);

        Client client = new Client(clock);
        client.login(as, "user1", "password123".toCharArray());
        System.out.println("1. Logged in without sending the password.");
        Credentials ticket = client.ticketFor(tgs, "service1");
        System.out.println("2. Got a ticket for service1, valid until " + ticket.expires + ".");
        client.use(service, ticket);
        System.out.println("3. Access granted to service1, and the service proved it is the real one.");

        System.out.println();
        System.out.println("Now as an attacker:");
        refused("Wrong password", () -> new Client(clock).login(as, "user1", "password124".toCharArray()));

        Authenticator proof = Authenticator.create("user1", "service1", clock);
        Messages.ServiceRequest request = new Messages.ServiceRequest(ticket.ticket, proof.seal(ticket.sessionKey, Protocol.SERVICE_REQUEST));
        service.accept(request);
        refused("Sending a copied request again", () -> service.accept(request));

        byte[] changed = ticket.ticket.clone();
        changed[20] ^= 1;
        refused("Changing one bit of a ticket", () -> service.accept(new Messages.ServiceRequest(changed, request.authenticator)));

        SecretKey guess = CryptoUtil.newKey();
        refused("Using a stolen ticket without its key", () -> service.accept(new Messages.ServiceRequest(ticket.ticket, proof.seal(guess, Protocol.SERVICE_REQUEST))));
    }

    private static void refused(String attack, Runnable attempt) {
        try {
            attempt.run();
        } catch (SecurityException e) {
            System.out.println("- " + attack + ": refused. " + e.getMessage() + ".");
            return;
        }
        throw new AssertionError(attack + " worked");
    }
}
