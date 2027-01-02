import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Base64;

/** Plain Java tests: each one is a method below, and no library is needed. */
public class KerberosTest {
    private static int passed, failed;

    // A fresh set of servers, with a clock the tests can move
    private final MovableClock clock = new MovableClock();
    private final SecretKey tgsKey = CryptoUtil.newKey();
    private final AuthenticationServer as = new AuthenticationServer(tgsKey, clock);
    private final TicketGrantingServer tgs = new TicketGrantingServer(tgsKey, clock);
    private final SecretKey mailKey = tgs.register("mail"), filesKey = tgs.register("files");
    private final Service mail = new Service("mail", mailKey, clock), files = new Service("files", filesKey, clock);
    private final Client ana = new Client(clock);

    private KerberosTest() {
        as.register("ana", PASSWORD.toCharArray());
        ana.login(as, "ana", PASSWORD.toCharArray());
    }

    private static final String PASSWORD = "correct horse";
    private static final String CHANGED = "was changed or has the wrong key";

    public static void main(String[] args) {
        test("one login opens two services", t -> {
            t.ana.use(t.mail, t.ana.ticketFor(t.tgs, "mail"));
            t.ana.use(t.files, t.ana.ticketFor(t.tgs, "files"));
        });
        test("a ticket works more than once, with a new proof each time", t -> {
            Credentials ticket = t.ana.ticketFor(t.tgs, "mail");
            t.ana.use(t.mail, ticket);
            t.ana.use(t.mail, ticket);
        });

        // The password
        test("a wrong password and an unknown user give the same answer", t -> {
            refused("Wrong username or password", () -> new Client(t.clock).login(t.as, "ana", "wrong".toCharArray()));
            refused("Wrong username or password", () -> new Client(t.clock).login(t.as, "nobody", PASSWORD.toCharArray()));
        });
        test("neither the password nor its key is in a login request", t -> {
            SecretKey key = CryptoUtil.keyFromPassword("ana", PASSWORD.toCharArray());
            String sent = new String(t.loginRequest(key).authenticator, StandardCharsets.ISO_8859_1);
            check(!sent.contains(PASSWORD) && !sent.contains(new String(key.getEncoded(), StandardCharsets.ISO_8859_1)));
        });
        test("the same password gives two users different keys", t ->
            check(!CryptoUtil.keyFromPassword("ana", PASSWORD.toCharArray()).equals(CryptoUtil.keyFromPassword("ben", PASSWORD.toCharArray()))));
        test("a ticket can't be asked for before logging in", t -> {
            try {
                new Client(t.clock).ticketFor(t.tgs, "mail");
            } catch (IllegalStateException e) {
                return;
            }
            throw new AssertionError("it was given one");
        });

        // Expiry
        test("a service ticket stops working after an hour", t -> {
            Credentials ticket = t.ana.ticketFor(t.tgs, "mail");
            t.clock.move(Protocol.SERVICE_TICKET_LIFE.minusSeconds(1));
            t.ana.use(t.mail, ticket);
            t.clock.move(Duration.ofSeconds(1));
            refused("service ticket has expired", () -> t.ana.use(t.mail, ticket));
        });
        test("a login stops working after eight hours", t -> {
            t.clock.move(Protocol.TGT_LIFE.minusSeconds(1));
            t.ana.ticketFor(t.tgs, "mail");
            t.clock.move(Duration.ofSeconds(1));
            refused("ticket-granting ticket has expired", () -> t.ana.ticketFor(t.tgs, "mail"));
        });
        test("a service ticket never outlives the login", t -> {
            t.clock.move(Protocol.TGT_LIFE.minusMinutes(10));
            check(t.ana.ticketFor(t.tgs, "mail").expires.equals(t.ana.tgt().expires));
        });
        test("a ticket from the future is refused", t -> {
            Credentials ticket = t.ana.ticketFor(t.tgs, "mail");
            t.clock.move(Duration.ofMinutes(-6));
            refused("not valid yet", () -> t.ana.use(t.mail, ticket));
        });

        // Replay
        test("a copied request is refused by every server", t -> {
            Messages.LoginRequest login = t.loginRequest(CryptoUtil.keyFromPassword("ana", PASSWORD.toCharArray()));
            t.as.login(login);
            refused("already used", () -> t.as.login(login));
            Messages.TicketRequest ticket = t.ticketRequest("mail");
            t.tgs.issue(ticket);
            refused("already used", () -> t.tgs.issue(ticket));
            Messages.ServiceRequest use = t.serviceRequest(t.ana.ticketFor(t.tgs, "mail"));
            t.mail.accept(use);
            refused("already used", () -> t.mail.accept(use));
        });
        test("a copied request is refused at every moment, even once it is forgotten", t -> {
            Messages.ServiceRequest use = t.serviceRequest(t.ana.ticketFor(t.tgs, "mail"));
            t.mail.accept(use);
            for (int minute = 0; minute < 12; minute++) {
                refused("service request", () -> t.mail.accept(use));
                t.clock.move(Duration.ofMinutes(1));
            }
        });
        test("a request kept back for six minutes is refused", t -> {
            Messages.ServiceRequest use = t.serviceRequest(t.ana.ticketFor(t.tgs, "mail"));
            t.clock.move(Duration.ofMinutes(6));
            refused("too old", () -> t.mail.accept(use));
        });
        test("old proofs are forgotten, so memory doesn't grow forever", t -> {
            SecretKey key = CryptoUtil.newKey();
            Authenticator.Checker checker = new Authenticator.Checker(t.clock);
            for (int i = 0; i < 50; i++) {
                checker.check(key, "p", "ana", "mail", Authenticator.create("ana", "mail", t.clock).seal(key, "p"));
                t.clock.move(Duration.ofMinutes(1));
            }
            check(checker.remembered() <= 6);
        });

        // Theft and tampering
        test("a stolen ticket is useless without its session key", t -> {
            byte[] stolen = t.ana.ticketFor(t.tgs, "mail").ticket;
            refused(CHANGED, () -> t.mail.accept(new Messages.ServiceRequest(stolen, Authenticator.create("ana", "mail", t.clock).seal(CryptoUtil.newKey(), Protocol.SERVICE_REQUEST))));
        });
        test("changing any single bit of a ticket is noticed", t -> {
            Messages.ServiceRequest use = t.serviceRequest(t.ana.ticketFor(t.tgs, "mail"));
            for (int bit = 0; bit < use.ticket.length * 8; bit++) {
                byte[] changed = use.ticket.clone();
                changed[bit / 8] ^= (byte) (1 << bit % 8);
                refused(CHANGED, () -> t.mail.accept(new Messages.ServiceRequest(changed, use.authenticator)));
            }
            t.mail.accept(use);  // the untouched one still works
        });
        test("a ticket cut short is refused", t -> {
            Messages.ServiceRequest use = t.serviceRequest(t.ana.ticketFor(t.tgs, "mail"));
            for (int length = 0; length < use.ticket.length; length++) {
                byte[] cut = java.util.Arrays.copyOf(use.ticket, length);
                refused(CHANGED, () -> t.mail.accept(new Messages.ServiceRequest(cut, use.authenticator)));
            }
        });
        test("a ticket for one service doesn't open another", t ->
            refused(CHANGED, () -> t.files.accept(t.serviceRequest(t.ana.ticketFor(t.tgs, "mail")))));
        test("a ticket that names another service is refused, even with the right key", t -> {
            SecretKey session = CryptoUtil.newKey();
            byte[] ticket = new Ticket("ana", "files", session, t.clock.instant(), t.clock.instant().plusSeconds(60)).seal(t.mailKey, Protocol.SERVICE_TICKET);
            refused("different service", () -> t.mail.accept(new Messages.ServiceRequest(ticket, Authenticator.create("ana", "mail", t.clock).seal(session, Protocol.SERVICE_REQUEST))));
        });
        test("a ticket request can't be pointed at another service", t ->
            refused("different service", () -> t.tgs.issue(new Messages.TicketRequest(t.ana.tgt().ticket, "files", t.ticketRequest("mail").authenticator))));
        test("a user can't claim to be someone else", t -> {
            Credentials ticket = t.ana.ticketFor(t.tgs, "mail");
            refused("different user", () -> t.mail.accept(new Messages.ServiceRequest(ticket.ticket, Authenticator.create("admin", "mail", t.clock).seal(ticket.sessionKey, Protocol.SERVICE_REQUEST))));
        });
        test("a message made for one step can't be used in another", t -> {
            SecretKey key = CryptoUtil.newKey();
            refused(CHANGED, () -> CryptoUtil.open(key, Protocol.SERVICE_REQUEST, CryptoUtil.seal(key, Protocol.SERVICE_REPLY, "x")));
        });
        test("an unknown service is refused", t -> refused("Unknown service", () -> t.ana.ticketFor(t.tgs, "nothing")));

        // The client checks the servers too
        test("a fake service can't answer", t -> {
            Service fake = new Service("mail", CryptoUtil.newKey(), t.clock);
            refused(CHANGED, () -> t.ana.use(fake, t.ana.ticketFor(t.tgs, "mail")));
        });
        test("an old reply can't be passed off as the answer to a new request", t -> {
            SecretKey key = CryptoUtil.keyFromPassword("ana", PASSWORD.toCharArray());
            Messages.TicketReply old = t.as.login(t.loginRequest(key));
            refused("different request", () -> Credentials.open(key, Protocol.LOGIN_REPLY, Authenticator.create("ana", Protocol.TGS, t.clock), old));
        });

        test("a reply for another service is refused", t -> {
            SecretKey key = CryptoUtil.newKey();
            Authenticator asked = Authenticator.create("ana", "mail", t.clock);
            Ticket other = new Ticket("ana", "files", CryptoUtil.newKey(), t.clock.instant(), t.clock.instant());
            refused("different service", () -> Credentials.open(key, Protocol.TICKET_REPLY, asked, new Messages.TicketReply(new byte[0], Credentials.seal(key, Protocol.TICKET_REPLY, other, asked.id))));
        });
        test("a service can't be imitated by repeating its old reply", t -> {
            Credentials ticket = t.ana.ticketFor(t.tgs, "mail");
            byte[] old = t.mail.accept(t.serviceRequest(ticket));
            Service parrot = new Service("mail", CryptoUtil.newKey(), t.clock) {
                @Override byte[] accept(Messages.ServiceRequest request) {
                    return old;
                }
            };
            refused("different request", () -> t.ana.use(parrot, ticket));
        });

        // Names and keys
        test("a name can't spill into the next field", t -> {
            String odd = "ana\n,mail:\u0000\u20ac";
            SecretKey key = CryptoUtil.newKey();
            String[] fields = CryptoUtil.open(key, "p", CryptoUtil.seal(key, "p", odd, "", "x"));
            check(fields.length == 3 && fields[0].equals(odd) && fields[1].isEmpty() && fields[2].equals("x"));
        });
        test("sealing the same thing twice looks different", t -> {
            SecretKey key = CryptoUtil.newKey();
            check(!Base64.getEncoder().encodeToString(CryptoUtil.seal(key, "p", "x")).equals(Base64.getEncoder().encodeToString(CryptoUtil.seal(key, "p", "x"))));
        });
        test("nobody can take over an existing name", t -> {
            try {
                t.as.register("ana", "other".toCharArray());
            } catch (IllegalArgumentException e) {
                return;
            }
            throw new AssertionError("the account was replaced");
        });

        System.out.println(passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }

    // The three requests, as someone listening would see them

    private Messages.LoginRequest loginRequest(SecretKey key) {
        return new Messages.LoginRequest("ana", Authenticator.create("ana", Protocol.TGS, clock).seal(key, Protocol.LOGIN));
    }

    private Messages.TicketRequest ticketRequest(String service) {
        return new Messages.TicketRequest(ana.tgt().ticket, service, Authenticator.create("ana", service, clock).seal(ana.tgt().sessionKey, Protocol.TICKET_REQUEST));
    }

    private Messages.ServiceRequest serviceRequest(Credentials ticket) {
        return new Messages.ServiceRequest(ticket.ticket, Authenticator.create("ana", ticket.service, clock).seal(ticket.sessionKey, Protocol.SERVICE_REQUEST));
    }

    private interface Body {
        void run(KerberosTest t) throws Exception;
    }

    private static void test(String name, Body body) {
        try {
            body.run(new KerberosTest());
            passed++;
            System.out.println("ok    " + name);
        } catch (Exception | AssertionError e) {
            failed++;
            System.out.println("FAIL  " + name + ": " + e);
        }
    }

    private static void check(boolean ok) {
        if (!ok) throw new AssertionError("not true");
    }

    /** The reason matters: a request refused for the wrong reason would hide a missing check. */
    private static void refused(String reason, Runnable attempt) {
        try {
            attempt.run();
        } catch (SecurityException e) {
            if (e.getMessage().contains(reason)) return;
            throw new AssertionError("refused, but because: " + e.getMessage());
        }
        throw new AssertionError("it was allowed");
    }

    private static final class MovableClock extends Clock {
        private Instant now = Instant.parse("2027-01-02T09:00:00Z");

        void move(Duration by) {
            now = now.plus(by);
        }

        @Override public Instant instant() {
            return now;
        }

        @Override public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override public Clock withZone(ZoneId zone) {
            return this;
        }
    }
}
