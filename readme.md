# Kerberos in Java

<img src="https://raw.githubusercontent.com/Hafiz-shamnad/hafiz-shamnad/main/assets/kerberos.png" alt="Three towers joined by a lit path, one for each step of a Kerberos login" width="100%">

A small version of the Kerberos login protocol in plain Java. I built it to learn how tickets and session keys let someone log in once and then reach a service without sending their password.

It runs as one program with no libraries to install. It is a learning project, not something to protect a real system with.

## How it works

```mermaid
sequenceDiagram
    participant C as Client
    participant AS as Authentication Server
    participant TGS as Ticket Granting Server
    participant S as Service
    Note over C: Makes a key from the password
    C->>AS: Username and a proof sealed with that key
    AS-->>C: Ticket Granting Ticket (TGT) and a sealed session key
    C->>TGS: TGT, service name and a fresh proof
    TGS-->>C: Service ticket and a sealed service session key
    C->>S: Service ticket and a fresh proof
    S-->>C: A sealed reply that only the real service could make
```

- The **password never leaves the client**. Both sides make the same key from it with PBKDF2, and the client shows it has that key.
- A **ticket** holds the user's name, the service, a session key and an expiry time. The client carries it but can't read it.
- A **proof** (Kerberos calls it an authenticator) goes with every request. It holds the time and a random number, and only someone with the session key can make one. Each works once.
- Everything sealed uses **AES-256-GCM**, so a message that was changed won't open.

## Run it

You need a Java JDK, version 8 or newer.

```bash
git clone https://github.com/Hafiz-shamnad/Kerberos.git
cd Kerberos
javac -d bin src/*.java test/*.java
java -cp bin Main
```

It logs in, uses a service, and then tries to cheat:

```
1. Logged in without sending the password.
2. Got a ticket for service1, valid until 2027-01-02T17:05:48Z.
3. Access granted to service1, and the service proved it is the real one.

Now as an attacker:
- Wrong password: refused. Wrong username or password.
- Sending a copied request again: refused. The service request was already used.
- Changing one bit of a ticket: refused. The service ticket was changed or has the wrong key.
- Using a stolen ticket without its key: refused. The service request was changed or has the wrong key.
```

### Tests

```bash
java -cp bin KerberosTest
```

There are 30, and most of them are attacks.

## What it stops

| Attack | What stops it |
|---|---|
| Listening for the password | It is never sent |
| Using a stolen ticket | It needs a fresh proof, made with the session key |
| Sending a copied request again | Each proof works once, and only for five minutes |
| Using an old ticket | Service tickets last an hour and logins eight |
| Changing a ticket | AES-GCM notices any changed bit |
| Using a ticket at another service | Each service has its own key, and its name is inside the ticket |
| Pretending to be another user | The name in the proof has to match the ticket |
| Pretending to be the service | The service has to open the ticket to answer |
| Finding out which usernames exist | An unknown user and a wrong password get the same answer |

## What it doesn't stop

- **Guessing a weak password.** Someone who records a login can try passwords against it on their own computer. PBKDF2 with 600,000 rounds makes each guess slow, but a weak password can still be found. Real Kerberos has the same problem
- **A stolen ticket and session key together.** That is a pass-the-ticket attack, and it works until the ticket expires
- **A stolen server key.** Whoever has the Ticket Granting Server's key can write any ticket they like, which is known as a golden ticket

It is also smaller than the real thing: everything runs inside one program, nothing is saved, and there is no renewing, forwarding or trust between realms. It doesn't use the real message format, so it can't talk to other Kerberos software.

## Files

| File | Purpose |
|---|---|
| `Main.java` | Runs a login from start to finish, then tries to cheat |
| `Client.java` | Logs in, asks for tickets and uses services |
| `AuthenticationServer.java` | Checks the proof and issues the TGT |
| `TicketGrantingServer.java` | Checks the TGT and issues service tickets |
| `Service.java` | Opens the service ticket and grants access |
| `Ticket.java` | What is inside a ticket, and when it expires |
| `Authenticator.java` | The proofs, and the memory of which were used |
| `Credentials.java` | What the client keeps: a ticket and its session key |
| `Messages.java` | What travels between the client and the servers |
| `CryptoUtil.java` | Makes keys, seals and opens messages |
| `Protocol.java` | Lifetimes and names every side agrees on |
| `test/KerberosTest.java` | The tests |

## License

[MIT](LICENSE)
