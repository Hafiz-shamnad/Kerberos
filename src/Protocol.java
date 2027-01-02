import java.time.Duration;

/** What every side has to agree on. */
final class Protocol {
    static final String REALM = "EXAMPLE.TEST";
    static final String TGS = "ticket-granting-server";

    static final Duration TGT_LIFE = Duration.ofHours(8);
    static final Duration SERVICE_TICKET_LIFE = Duration.ofHours(1);
    /** How far apart two clocks may be. Real Kerberos also uses five minutes. */
    static final Duration CLOCK_SKEW = Duration.ofMinutes(5);

    // The purpose of each sealed message
    static final String LOGIN = "login request";
    static final String LOGIN_REPLY = "login reply";
    static final String TGT = "ticket-granting ticket";
    static final String TICKET_REQUEST = "ticket request";
    static final String TICKET_REPLY = "ticket reply";
    static final String SERVICE_TICKET = "service ticket";
    static final String SERVICE_REQUEST = "service request";
    static final String SERVICE_REPLY = "service reply";

    private Protocol() {
    }
}
