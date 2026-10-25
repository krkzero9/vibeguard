// Semgrep rule tests for the newer rules in rules/android.yml.
// "ruleid: X" means the next line must be flagged by X; "ok: X" means it must not be.
package test;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import java.security.SecureRandom;
import java.util.Random;

class Tokens {
    private final Random random = new Random();

    String makeSession() {
        // ruleid: insecure-random
        String sessionToken = Long.toHexString(new Random().nextLong());
        return sessionToken;
    }

    String generateResetCode() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 6; i++) {
            // ruleid: insecure-random
            sb.append(random.nextInt(10));
        }
        return sb.toString();
    }

    int rollDice() {
        // ok: insecure-random
        return random.nextInt(6) + 1;
    }

    String safeToken() {
        // ok: insecure-random
        return Long.toHexString(new SecureRandom().nextLong());
    }

    void notify(Context context, Intent intent) {
        // ruleid: pending-intent-mutable
        PendingIntent a = PendingIntent.getActivity(context, 0, intent, PendingIntent.FLAG_MUTABLE);
        // ruleid: pending-intent-mutable
        PendingIntent b = PendingIntent.getBroadcast(context, 0, intent, 167772160);
        // ok: pending-intent-mutable
        PendingIntent c = PendingIntent.getActivity(context, 0, intent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        // ok: pending-intent-mutable
        PendingIntent d = PendingIntent.getService(context, 0, intent, 201326592);
    }
}
