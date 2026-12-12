package com.securepam.keycloak;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Logger;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.email.EmailException;
import org.keycloak.email.EmailSenderProvider;
import org.keycloak.events.Errors;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * SecurePAM Email OTP Authenticator SPI for Keycloak 24.
 *
 * Security guarantees:
 *  - Cryptographically secure 6-digit OTP via SecureRandom.
 *  - Only salted SHA-256 hash bound to the authentication session ID is stored server-side;
 *    plaintext OTP codes are NEVER logged or persisted in a database.
 *  - 5-minute TTL, maximum 5 failed attempts per challenge, 60-second resend cooldown.
 *  - Account-level (5 / 15m) and IP-level (15 / 15m) sliding-window send rate limits.
 *  - Single-use validation; resend immediately invalidates any prior OTP.
 *  - Uses only the verified email address from the authenticated Keycloak UserModel.
 *  - Emits HMAC-SHA256 webhook audit events to SecurePAM on success and failure.
 *  - Sets session note `securepam_amr=email_otp` so the backend can distinguish
 *    email OTP assurance from stronger TOTP/WebAuthn authenticators.
 */
public class EmailOtpAuthenticator implements Authenticator {

    private static final Logger LOGGER =
            Logger.getLogger(EmailOtpAuthenticator.class.getName());
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final HttpClient HTTP_CLIENT =
            HttpClient.newBuilder()
                    .version(HttpClient.Version.HTTP_1_1)
                    .connectTimeout(Duration.ofSeconds(3))
                    .build();

    private static final long OTP_TTL_MS = 5L * 60L * 1000L;          // 5 minutes
    private static final long RESEND_COOLDOWN_MS = 60L * 1000L;       // 60 seconds
    private static final int MAX_ATTEMPTS = 5;
    private static final long RATE_WINDOW_MS = 15L * 60L * 1000L;     // 15 minutes
    private static final int MAX_USER_SENDS_PER_WINDOW = 5;
    private static final int MAX_IP_SENDS_PER_WINDOW = 15;

    private static final String NOTE_HASH = "securepam.email_otp.hash";
    private static final String NOTE_SALT = "securepam.email_otp.salt";
    private static final String NOTE_EXPIRES = "securepam.email_otp.expires_at";
    private static final String NOTE_ATTEMPTS = "securepam.email_otp.attempts";
    private static final String NOTE_LAST_SENT = "securepam.email_otp.last_sent_at";
    private static final String NOTE_USED = "securepam.email_otp.used";

    private static final ConcurrentHashMap<String, Deque<Long>> SEND_WINDOWS =
            new ConcurrentHashMap<>();

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        UserModel user = context.getUser();
        if (user == null || user.getEmail() == null || user.getEmail().isBlank() || !user.isEmailVerified()) {
            LOGGER.warning("SECUREPAM_EMAIL_OTP_BLOCKED reason=unverified_or_missing_email");
            context.getEvent().error(Errors.INVALID_USER_CREDENTIALS);
            String errMsg = (user != null && user.getEmail() != null && !user.getEmail().isBlank() && !user.isEmailVerified())
                    ? "Your email address must be verified before signing in. Please open the verification link sent to your registered inbox."
                    : "Email verification is unavailable for this account. Contact your administrator.";
            Response challenge = renderForm(
                    context,
                    "",
                    errMsg,
                    0,
                    true
            );
            context.failureChallenge(AuthenticationFlowError.INVALID_USER, challenge);
            return;
        }

        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        String existingHash = authSession.getAuthNote(NOTE_HASH);
        long now = System.currentTimeMillis();
        long expiresAt = parseLong(authSession.getAuthNote(NOTE_EXPIRES), 0L);

        // Reuse active non-expired challenge on page refresh rather than spamming email
        if (existingHash != null && !existingHash.isBlank() && expiresAt > now
                && !"true".equals(authSession.getAuthNote(NOTE_USED))) {
            context.challenge(renderForm(context, maskEmail(user.getEmail()), null, remainingCooldownSeconds(authSession, now), false));
            return;
        }

        String sendErr = issueAndSendOtp(context, user, now);
        if (sendErr != null) {
            Response challenge = renderForm(context, maskEmail(user.getEmail()), sendErr, remainingCooldownSeconds(authSession, now), false);
            context.failureChallenge(AuthenticationFlowError.INTERNAL_ERROR, challenge);
            return;
        }

        context.challenge(renderForm(context, maskEmail(user.getEmail()), null, remainingCooldownSeconds(authSession, now), false));
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        UserModel user = context.getUser();
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();

        if (formData.containsKey("restart")) {
            clearChallengeNotes(authSession);
            context.resetFlow();
            return;
        }

        if (user == null || user.getEmail() == null || user.getEmail().isBlank() || !user.isEmailVerified()) {
            context.getEvent().error(Errors.INVALID_USER_CREDENTIALS);
            context.failureChallenge(
                    AuthenticationFlowError.INVALID_USER,
                    renderForm(context, "", "Verification failed. Please sign in again.", 0, true)
            );
            return;
        }

        long now = System.currentTimeMillis();
        String masked = maskEmail(user.getEmail());

        if (formData.containsKey("resend")) {
            long waitSec = remainingCooldownSeconds(authSession, now);
            if (waitSec > 0) {
                context.challenge(renderForm(
                        context,
                        masked,
                        "Please wait " + waitSec + " seconds before requesting a new verification code.",
                        waitSec,
                        false
                ));
                return;
            }
            String sendErr = issueAndSendOtp(context, user, now);
            if (sendErr != null) {
                context.challenge(renderForm(context, masked, sendErr, remainingCooldownSeconds(authSession, now), false));
                return;
            }
            Response resp = context.form()
                    .setAttribute("maskedEmail", masked)
                    .setAttribute("resendCooldownSeconds", remainingCooldownSeconds(authSession, now))
                    .setAttribute("infoMessage", "A new 6-digit verification code has been sent. Previous codes are invalidated.")
                    .createForm("email-otp.ftl");
            context.challenge(resp);
            return;
        }

        String submitted = formData.getFirst("otp");
        String cleaned = submitted == null ? "" : submitted.replaceAll("\\s+", "");

        String expectedHash = authSession.getAuthNote(NOTE_HASH);
        String salt = authSession.getAuthNote(NOTE_SALT);
        long expiresAt = parseLong(authSession.getAuthNote(NOTE_EXPIRES), 0L);
        int attempts = (int) parseLong(authSession.getAuthNote(NOTE_ATTEMPTS), 0L);
        boolean used = "true".equals(authSession.getAuthNote(NOTE_USED));

        if (used || expectedHash == null || expectedHash.isBlank() || salt == null || salt.isBlank()) {
            recordFailure(context, user, "challenge_missing_or_replayed");
            context.failureChallenge(
                    AuthenticationFlowError.INVALID_CREDENTIALS,
                    renderForm(context, masked, "Verification code is invalid or has already been used. Request a new code.", remainingCooldownSeconds(authSession, now), false)
            );
            return;
        }

        if (now > expiresAt) {
            clearChallengeNotes(authSession);
            recordFailure(context, user, "otp_expired");
            context.failureChallenge(
                    AuthenticationFlowError.EXPIRED_CODE,
                    renderForm(context, masked, "Verification code has expired. Please request a new code.", remainingCooldownSeconds(authSession, now), false)
            );
            return;
        }

        if (attempts >= MAX_ATTEMPTS) {
            clearChallengeNotes(authSession);
            recordFailure(context, user, "max_attempts_exceeded");
            context.failureChallenge(
                    AuthenticationFlowError.INVALID_CREDENTIALS,
                    renderForm(context, masked, "Maximum verification attempts exceeded. Please request a new code.", remainingCooldownSeconds(authSession, now), false)
            );
            return;
        }

        if (!cleaned.matches("^[0-9]{6}$")) {
            attempts++;
            authSession.setAuthNote(NOTE_ATTEMPTS, String.valueOf(attempts));
            recordFailure(context, user, "malformed_otp");
            context.failureChallenge(
                    AuthenticationFlowError.INVALID_CREDENTIALS,
                    renderForm(context, masked, "Enter a valid 6-digit numeric verification code.", remainingCooldownSeconds(authSession, now), false)
            );
            return;
        }

        String sessionBinding = authSession.getParentSession() != null
                ? authSession.getParentSession().getId()
                : authSession.getTabId();
        String candidateHash = hashOtp(user.getId(), sessionBinding, salt, cleaned);

        boolean valid = MessageDigest.isEqual(
                expectedHash.getBytes(StandardCharsets.UTF_8),
                candidateHash.getBytes(StandardCharsets.UTF_8)
        );

        if (!valid) {
            attempts++;
            authSession.setAuthNote(NOTE_ATTEMPTS, String.valueOf(attempts));
            if (attempts >= MAX_ATTEMPTS) {
                clearChallengeNotes(authSession);
            }
            recordFailure(context, user, "invalid_otp");
            String msg = attempts >= MAX_ATTEMPTS
                    ? "Verification failed. Maximum attempts reached; please request a new code."
                    : "Invalid verification code. Please check your email and try again.";
            context.failureChallenge(
                    AuthenticationFlowError.INVALID_CREDENTIALS,
                    renderForm(context, masked, msg, remainingCooldownSeconds(authSession, now), false)
            );
            return;
        }

        // Single-use invalidation immediately on success
        clearChallengeNotes(authSession);
        authSession.setAuthNote(NOTE_USED, "true");

        // Record assurance method on the user session so token mappers distinguish email_otp from TOTP/WebAuthn
        authSession.setUserSessionNote("securepam_amr", "email_otp");
        authSession.setUserSessionNote("securepam_auth_method", "email_otp");

        LOGGER.info("SECUREPAM_EMAIL_OTP_SUCCESS realm=" + safe(context.getRealm().getName())
                + " userId=" + safe(user.getId()));
        pushAuditWebhook(context, user, "EMAIL_OTP_SUCCESS", "");
        context.success();
    }

    private String issueAndSendOtp(AuthenticationFlowContext context, UserModel user, long now) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        String ip = context.getConnection() != null ? safe(context.getConnection().getRemoteAddr()) : "unknown";

        if (!allowSend("user:" + user.getId(), MAX_USER_SENDS_PER_WINDOW, now)
                || !allowSend("ip:" + ip, MAX_IP_SENDS_PER_WINDOW, now)) {
            LOGGER.warning("SECUREPAM_EMAIL_OTP_RATE_LIMITED userId=" + safe(user.getId()));
            pushAuditWebhook(context, user, "EMAIL_OTP_FAILURE", "rate_limited");
            return "Too many verification code requests. Please wait before trying again.";
        }

        // Generate cryptographically secure 6-digit OTP & per-challenge salt
        int codeInt = SECURE_RANDOM.nextInt(1_000_000);
        String otpCode = String.format("%06d", codeInt);
        byte[] saltBytes = new byte[16];
        SECURE_RANDOM.nextBytes(saltBytes);
        String salt = HexFormat.of().formatHex(saltBytes);

        String sessionBinding = authSession.getParentSession() != null
                ? authSession.getParentSession().getId()
                : authSession.getTabId();
        String hash = hashOtp(user.getId(), sessionBinding, salt, otpCode);

        // Replace previous challenge state immediately (invalidates any earlier code)
        authSession.setAuthNote(NOTE_HASH, hash);
        authSession.setAuthNote(NOTE_SALT, salt);
        authSession.setAuthNote(NOTE_EXPIRES, String.valueOf(now + OTP_TTL_MS));
        authSession.setAuthNote(NOTE_ATTEMPTS, "0");
        authSession.setAuthNote(NOTE_LAST_SENT, String.valueOf(now));
        authSession.setAuthNote(NOTE_USED, "false");

        Map<String, String> smtpConfig = context.getRealm().getSmtpConfig();
        if (smtpConfig == null || smtpConfig.get("host") == null || smtpConfig.get("host").isBlank()) {
            clearChallengeNotes(authSession);
            LOGGER.severe("SECUREPAM_EMAIL_OTP_SMTP_NOT_CONFIGURED realm=" + safe(context.getRealm().getName()));
            return "Email delivery is not configured on the identity server. Contact your administrator.";
        }

        String displayName = resolveDisplayName(user);
        String assignedRole = resolveAssignedRole(user);
        String subject = "SecurePAM | Login Verification Code";
        String textBody = buildTextEmail(displayName, assignedRole, otpCode);
        String htmlBody = buildHtmlEmail(displayName, assignedRole, otpCode);

        try {
            EmailSenderProvider sender = context.getSession().getProvider(EmailSenderProvider.class);
            sender.send(smtpConfig, user, subject, textBody, htmlBody);
            LOGGER.info("SECUREPAM_EMAIL_OTP_SENT realm=" + safe(context.getRealm().getName())
                    + " userId=" + safe(user.getId()));
            return null;
        } catch (EmailException ex) {
            clearChallengeNotes(authSession);
            LOGGER.severe("SECUREPAM_EMAIL_OTP_SEND_FAILED userId=" + safe(user.getId())
                    + " error=" + ex.getClass().getSimpleName());
            pushAuditWebhook(context, user, "EMAIL_OTP_FAILURE", "smtp_delivery_failed");
            return "Unable to deliver verification email at this time. Please check SMTP configuration and retry.";
        }
    }

    private static String resolveDisplayName(UserModel user) {
        String first = user.getFirstName() != null ? user.getFirstName().trim() : "";
        String last = user.getLastName() != null ? user.getLastName().trim() : "";
        if (!first.isEmpty() && !last.isEmpty()) {
            return first + " " + last;
        }
        if (!first.isEmpty()) {
            return first;
        }
        if (user.getUsername() != null && !user.getUsername().isBlank()) {
            return user.getUsername().trim();
        }
        return "User";
    }

    private static String resolveAssignedRole(UserModel user) {
        String[] knownRoles = {"ADMIN", "OPERATOR", "APPROVER", "AUDITOR", "VIEWER"};
        try {
            var roles = user.getRealmRoleMappingsStream()
                    .map(r -> r.getName() == null ? "" : r.getName().toUpperCase())
                    .toList();
            for (String role : knownRoles) {
                if (roles.contains(role)) {
                    return role;
                }
            }
        } catch (Exception ignored) {
            // fall back gracefully
        }
        String u = user.getUsername() == null ? "" : user.getUsername().toLowerCase();
        if (u.contains("admin")) return "ADMIN";
        if (u.contains("operator")) return "OPERATOR";
        if (u.contains("approver")) return "APPROVER";
        if (u.contains("auditor")) return "AUDITOR";
        if (u.contains("viewer")) return "VIEWER";
        return "USER";
    }

    private static String buildTextEmail(String displayName, String assignedRole, String otpCode) {
        return "Dear " + displayName + ",\n\n"
                + "A login request has been initiated for your SecurePAM account.\n"
                + "Account role: " + assignedRole + "\n\n"
                + "Your verification code is:\n"
                + otpCode + "\n\n"
                + "This code is valid for five minutes and can only be used once.\n\n"
                + "If you did not initiate this request, do not share the verification code and contact your system administrator.\n\n"
                + "Regards,\n"
                + "SecurePAM Security\n"
                + "Risk-Adaptive Privileged Access Management Platform\n";
    }

    private static String buildHtmlEmail(String displayName, String assignedRole, String otpCode) {
        String safeName = escapeHtml(displayName);
        String safeRole = escapeHtml(assignedRole);
        String safeCode = escapeHtml(otpCode);
        return "<!doctype html><html><body style=\"margin:0;padding:24px;background:#0f172a;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#e2e8f0;\">"
                + "<div style=\"max-width:540px;margin:0 auto;background:#1e293b;border:1px solid #334155;border-radius:12px;padding:28px;\">"
                + "<div style=\"font-size:18px;font-weight:700;color:#38bdf8;margin-bottom:4px;\">SecurePAM Security</div>"
                + "<div style=\"font-size:12px;color:#94a3b8;margin-bottom:20px;\">Risk-Adaptive Privileged Access Management Platform</div>"
                + "<p style=\"margin:0 0 14px;font-size:15px;color:#f1f5f9;\">Dear " + safeName + ",</p>"
                + "<p style=\"margin:0 0 8px;font-size:14px;line-height:1.5;color:#cbd5e1;\">A login request has been initiated for your SecurePAM account.</p>"
                + "<p style=\"margin:0 0 16px;font-size:13px;color:#94a3b8;\">Account role: <strong style=\"color:#38bdf8;\">" + safeRole + "</strong></p>"
                + "<p style=\"margin:0 0 10px;font-size:13px;color:#94a3b8;\">Your verification code is:</p>"
                + "<div style=\"background:#020617;border:1px solid #0284c7;border-radius:8px;padding:16px;text-align:center;font-family:monospace;font-size:32px;letter-spacing:8px;font-weight:700;color:#38bdf8;margin:0 0 18px;\">"
                + safeCode + "</div>"
                + "<p style=\"margin:0 0 12px;font-size:13px;line-height:1.5;color:#cbd5e1;\">This code is valid for <strong>five minutes</strong> and can only be used once.</p>"
                + "<p style=\"margin:0 0 20px;font-size:12px;line-height:1.5;color:#94a3b8;\">If you did not initiate this request, do not share the verification code and contact your system administrator.</p>"
                + "<hr style=\"border:none;border-top:1px solid #334155;margin:18px 0;\"/>"
                + "<div style=\"font-size:12px;color:#64748b;\">Regards,<br/>SecurePAM Security &middot; Risk-Adaptive Privileged Access Management Platform</div>"
                + "</div></body></html>";
    }

    private Response renderForm(
            AuthenticationFlowContext context,
            String maskedEmail,
            String errorMessage,
            long cooldownSec,
            boolean hideInputs) {
        var form = context.form()
                .setAttribute("maskedEmail", maskedEmail)
                .setAttribute("resendCooldownSeconds", cooldownSec)
                .setAttribute("hideInputs", hideInputs);
        if (errorMessage != null && !errorMessage.isBlank()) {
            form.setAttribute("otpErrorMessage", errorMessage);
        }
        return form.createForm("email-otp.ftl");
    }

    private void recordFailure(AuthenticationFlowContext context, UserModel user, String reason) {
        context.getEvent().error(Errors.INVALID_USER_CREDENTIALS);
        LOGGER.warning("SECUREPAM_EMAIL_OTP_FAILURE realm=" + safe(context.getRealm().getName())
                + " userId=" + safe(user.getId()) + " reason=" + safe(reason));
        pushAuditWebhook(context, user, "EMAIL_OTP_FAILURE", reason);
    }

    private static void pushAuditWebhook(
            AuthenticationFlowContext context,
            UserModel user,
            String eventType,
            String reason) {
        String webhookUrl = System.getenv("SECUREPAM_WEBHOOK_URL");
        String webhookSecret = System.getenv("SECUREPAM_WEBHOOK_SECRET");
        if (webhookUrl == null || webhookUrl.isBlank()
                || webhookSecret == null || webhookSecret.isBlank()) {
            return;
        }
        try {
            long nowMs = System.currentTimeMillis();
            String ts = String.valueOf(Instant.now().getEpochSecond());
            String ip = context.getConnection() != null ? safe(context.getConnection().getRemoteAddr()) : "";
            String clientId = context.getAuthenticationSession() != null
                    && context.getAuthenticationSession().getClient() != null
                    ? safe(context.getAuthenticationSession().getClient().getClientId()) : "";
            String evId = "eotp-" + nowMs + "-" + SECURE_RANDOM.nextInt(100_000);
            String json = String.format(
                    "{\"id\":\"%s\",\"type\":\"%s\",\"error\":\"%s\",\"realmId\":\"%s\",\"userId\":\"%s\",\"clientId\":\"%s\",\"ipAddress\":\"%s\",\"time\":%d,\"details\":{\"auth_method\":\"email_otp\",\"reason\":\"%s\"}}",
                    escapeJson(evId),
                    escapeJson(eventType),
                    escapeJson(reason),
                    escapeJson(safe(context.getRealm().getName())),
                    escapeJson(safe(user.getId())),
                    escapeJson(clientId),
                    escapeJson(ip),
                    nowMs,
                    escapeJson(reason)
            );
            String sig = hmacSha256Hex(webhookSecret, ts + "." + json);
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(webhookUrl))
                    .timeout(Duration.ofSeconds(4))
                    .header("Content-Type", "application/json")
                    .header("X-SecurePAM-Timestamp", ts)
                    .header("X-SecurePAM-Signature", "sha256=" + sig)
                    .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                    .build();
            CompletableFuture<HttpResponse<Void>> fut =
                    HTTP_CLIENT.sendAsync(req, HttpResponse.BodyHandlers.discarding());
            fut.exceptionally(ex -> null);
        } catch (Exception ex) {
            LOGGER.warning("SECUREPAM_EMAIL_OTP_WEBHOOK_ERROR: " + ex.getClass().getSimpleName());
        }
    }

    private static boolean allowSend(String key, int maxInWindow, long now) {
        Deque<Long> q = SEND_WINDOWS.computeIfAbsent(key, k -> new ArrayDeque<>());
        synchronized (q) {
            while (!q.isEmpty() && (now - q.peekFirst()) > RATE_WINDOW_MS) {
                q.pollFirst();
            }
            if (q.size() >= maxInWindow) {
                return false;
            }
            q.addLast(now);
            return true;
        }
    }

    private static long remainingCooldownSeconds(AuthenticationSessionModel authSession, long now) {
        long lastSent = parseLong(authSession.getAuthNote(NOTE_LAST_SENT), 0L);
        long elapsed = now - lastSent;
        if (lastSent <= 0 || elapsed >= RESEND_COOLDOWN_MS) {
            return 0L;
        }
        return (RESEND_COOLDOWN_MS - elapsed + 999L) / 1000L;
    }

    private static void clearChallengeNotes(AuthenticationSessionModel authSession) {
        authSession.removeAuthNote(NOTE_HASH);
        authSession.removeAuthNote(NOTE_SALT);
        authSession.removeAuthNote(NOTE_EXPIRES);
        authSession.removeAuthNote(NOTE_ATTEMPTS);
    }

    private static String hashOtp(String userId, String sessionBinding, String salt, String otpCode) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            String material = safe(userId) + ":" + safe(sessionBinding) + ":" + salt + ":" + otpCode;
            return HexFormat.of().formatHex(md.digest(material.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String maskEmail(String email) {
        int at = email.indexOf('@');
        if (at <= 1) {
            return "***" + (at >= 0 ? email.substring(at) : "");
        }
        String local = email.substring(0, at);
        String domain = email.substring(at);
        int show = Math.min(2, local.length());
        return local.substring(0, show) + "***" + domain;
    }

    private static long parseLong(String v, long fallback) {
        if (v == null || v.isBlank()) return fallback;
        try {
            return Long.parseLong(v.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static String hmacSha256Hex(String secret, String message) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return HexFormat.of().formatHex(mac.doFinal(message.getBytes(StandardCharsets.UTF_8)));
    }

    private static String escapeHtml(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    private static String escapeJson(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static String safe(String v) {
        return v == null ? "" : v.replaceAll("[\\r\\n]", "");
    }

    @Override
    public boolean requiresUser() {
        return true;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return user != null && user.getEmail() != null && !user.getEmail().isBlank();
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
        // Email OTP uses the user's verified email attribute; no extra required action needed.
    }

    @Override
    public void close() {
        // No per-instance resources.
    }
}
