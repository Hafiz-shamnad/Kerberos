/** What travels between the client and the servers. Everything here can be seen by someone listening. */
final class Messages {
    private Messages() {
    }

    static final class LoginRequest {
        final String username;
        final byte[] authenticator;

        LoginRequest(String username, byte[] authenticator) {
            this.username = username;
            this.authenticator = authenticator;
        }
    }

    static final class TicketRequest {
        final byte[] tgt;
        final String service;
        final byte[] authenticator;

        TicketRequest(byte[] tgt, String service, byte[] authenticator) {
            this.tgt = tgt;
            this.service = service;
            this.authenticator = authenticator;
        }
    }

    static final class ServiceRequest {
        final byte[] ticket;
        final byte[] authenticator;

        ServiceRequest(byte[] ticket, byte[] authenticator) {
            this.ticket = ticket;
            this.authenticator = authenticator;
        }
    }

    /** A ticket the client can't open, and the session key sealed so that only the client can. */
    static final class TicketReply {
        final byte[] ticket;
        final byte[] forClient;

        TicketReply(byte[] ticket, byte[] forClient) {
            this.ticket = ticket;
            this.forClient = forClient;
        }
    }
}
