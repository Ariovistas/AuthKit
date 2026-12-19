package io.ariovistas.authkit.walkthrough;

import java.time.Instant;
import java.util.Map;

/**
 * Prints the authenticator code a demo administrator's phone would show right now, so you can
 * sign in to the console by hand without scanning anything:
 * {@code java -cp authkit-walkthrough-all.jar io.ariovistas.authkit.walkthrough.DemoCode ada}.
 * Works only for the published demo seeds.
 */
public final class DemoCode {

    static final Map<String, Person> PEOPLE = Map.of(
            "ada", DemoAccounts.ADA, "grace", DemoAccounts.GRACE, "max", DemoAccounts.MAX);

    private DemoCode() {
    }

    public static void main(String[] args) {
        String login = args.length > 0 ? args[0] : "ada";
        Person person = PEOPLE.get(login);
        if (person == null) {
            System.err.println("Demo authenticators exist for: ada, grace, max");
            System.exit(2);
        }
        Instant now = Instant.now();
        long left = 30 - now.getEpochSecond() % 30;
        System.out.println(person.codeAt(now) + "   (" + login + ", valid for about " + left + "s more)");
    }
}
