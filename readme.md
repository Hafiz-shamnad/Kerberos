# Kerberos in Java

<img src="https://raw.githubusercontent.com/Hafiz-shamnad/hafiz-shamnad/main/assets/kerberos.png" alt="Three towers joined by a lit path, one for each step of a Kerberos login" width="100%">

A small version of the Kerberos login protocol in plain Java. I built it to learn how tickets and session keys let someone log in once and then reach a service without sending their password again.

It runs as one program with no libraries to install. It is a learning project, not something to protect a real system with.

## How it works

```mermaid
sequenceDiagram
    participant C as Client
    participant AS as Authentication Server
    participant TGS as Ticket Granting Server
    participant S as Service
    C->>AS: Username and password
    AS-->>C: Ticket Granting Ticket (TGT) and session key
    C->>TGS: TGT, session key and service name
    TGS-->>C: Service ticket and service session key
    C->>S: Service ticket
    S-->>C: Access granted
```

- The **TGT** is encrypted with a key that only the two servers know, so the client can carry it but not read it.
- The **service ticket** is encrypted with the service's own key, so only that service can open it.
- Every ticket gets a new random AES key.

## Run it

You need a Java JDK, version 8 or newer.

```bash
git clone https://github.com/Hafiz-shamnad/Kerberos.git
cd Kerberos
javac -d bin src/*.java
java -cp bin Main
```

You should see:

```
Authenticated and received TGT.
Access granted to service1
```

The demo user and service are set in the code: `user1` in `AuthenticationServer.java` and `service1` in `TicketGrantingServer.java`.

## What it rejects

| Attempt | Result |
|---|---|
| Wrong password | `Invalid credentials` |
| Asking for a service ticket before logging in | `Client is not authenticated.` |
| A session key that doesn't match the TGT | `Invalid TGT or session key` |
| A service that doesn't exist | `Unknown service` |
| A ticket opened with the wrong service key | Decryption fails |

## How it differs from real Kerberos

| Real Kerberos | This project |
|---|---|
| The password never leaves the client. A key made from it is used instead. | The client sends the password to the Authentication Server. |
| Session keys are sent encrypted. | Session keys are passed as plain Java objects. |
| Tickets hold the user's name and an expiry time. | Tickets hold only a session key and never expire. |
| Authenticators with timestamps help stop a stolen ticket being reused. | The same ticket can be used more than once. |
| Encryption also detects tampering. | AES-CBC hides the content but does not check its integrity. |
| Servers talk over a network. | Everything runs inside one program. |

## What I'd improve next

1. Add the username, an issue time and an expiry time to each ticket
2. Add timestamped authenticators and refuse repeated ones
3. Derive the client's key from the password, so the password is never sent
4. Move from AES-CBC to AES-GCM, so changed tickets are detected

## Files

| File | Purpose |
|---|---|
| `Main.java` | Runs the whole login from start to finish |
| `Client.java` | Logs in and asks for tickets |
| `AuthenticationServer.java` | Checks the password and issues the TGT |
| `TicketGrantingServer.java` | Checks the TGT and issues service tickets |
| `Service.java` | Opens the service ticket and grants access |
| `ServiceTicket.java` | Holds a service ticket and its session key |
| `CryptoUtil.java` | Creates AES keys, encrypts and decrypts |

## License

[MIT](LICENSE)
