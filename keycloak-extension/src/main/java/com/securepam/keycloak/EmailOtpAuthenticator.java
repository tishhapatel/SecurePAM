package com.securepam.keycloak;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import java.util.logging.Logger;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.email.EmailException;
import org.keycloak.email.EmailSenderProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Distinct Email OTP authenticator SPI for SecurePAM (separate from TOTP/WebAuthn).
 * Fails closed when user email or realm SMTP settings are absent; never logs OTP secrets.
 */
public class EmailOtpAuthenticator implements Authenticator {

    private static final Logger LOGGER = Logger.getLogger(EmailOtpAuthenticator.class.getName());
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final long OTP_TTL_MS = 5 * 60 * 1000L;
    private static final long RESEND_COOLDOWN_MS = 30 * 1000L;
    private static final int MAX_ATTEMPTS = 5;

    private static final String NOTE_HASH = "SECUREPAM_EMAIL_OTP_HASH";
    private static final String NOTE_SALT = "SECUREPAM_EMAIL_OTP_SALT";
    private static final String NOTE_EXPIRY = "SECUREPAM_EMAIL_OTP_EXPIRY";
    private static final String NOTE_ATTEMPTS = "SECUREPAM_EMAIL_OTP_ATTEMPTS";
    private static final String NOTE_SENT_AT = "SECUREPAM_EMAIL_OTP_SENT_AT";

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        UserModel user = context.getUser();
        if (user == null || user.getEmail() == null || user.getEmail().isBlank()) {
            Response challenge = context.form()
                    .setAttribute("emailMasked", "")
                    .setError("Email OTP is required, but no email address is registered for this account.")
                    .createForm("email-otp.ftl");
            context.failureChallenge(AuthenticationFlowError.INVALID_USER, challenge);
            return;
        }

        if (!sendChallenge(context, user, false)) {
            return;
        }
        Response challenge = context.form()
                .setAttribute("emailMasked", maskEmail(user.getEmail()))
                .createForm("email-otp.ftl");
        context.challenge(challenge);
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        UserModel user = context.getUser();
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();

        if (user == null || user.getEmail() == null || user.getEmail().isBlank()) {
            context.failure(AuthenticationFlowError.INVALID_USER);
            return;
        }

        if (formData.containsKey("resend")) {
            long lastSent = parseLong(authSession.getAuthNote(NOTE_SENT_AT), 0L);
            if (System.currentTimeMillis() - lastSent < RESEND_COOLDOWN_MS) {
                Response waitForm = context.form()
                        .setAttribute("emailMasked", maskEmail(user.getEmail()))
                        .setError("Please wait at least 30 seconds before requesting another code.")
                        .createForm("email-otp.ftl");
                context.challenge(waitForm);
                return;
            }
            if (!sendChallenge(context, user, true)) {
                return;
            }
            Response sentForm = context.form()
                    .setAttribute("emailMasked", maskEmail(user.getEmail()))
                    .setInfo("A new 6-digit verification code has been emailed.")
                    .createForm("email-otp.ftl");
            context.challenge(sentForm);
            return;
        }

        String submitted = formData.getFirst("emailCode");
        submitted = submitted == null ? "" : submitted.trim();

        String storedHash = authSession.getAuthNote(NOTE_HASH);
        String salt = authSession.getAuthNote(NOTE_SALT);
        long expiry = parseLong(authSession.getAuthNote(NOTE_EXPIRY), 0L);
        int attempts = (int) parseLong(authSession.getAuthNote(NOTE_ATTEMPTS), 0L);

        if (storedHash == null || salt == null || System.currentTimeMillis() > expiry) {
            clearNotes(authSession);
            context.getEvent().error("invalid_email_otp");
            Response expiredForm = context.form()
                    .setAttribute("emailMasked", maskEmail(user.getEmail()))
                    .setError("Verification code expired. Click Resend Code for a new one.")
                    .createForm("email-otp.ftl");
            context.failureChallenge(AuthenticationFlowError.EXPIRED_CODE, expiredForm);
            return;
        }

        if (attempts >= MAX_ATTEMPTS) {
            clearNotes(authSession);
            context.getEvent().error("invalid_email_otp");
            Response lockedForm = context.form()
                    .setAttribute("emailMasked", maskEmail(user.getEmail()))
                    .setError("Maximum verification attempts exceeded. Click Resend Code to issue a fresh code.")
                    .createForm("email-otp.ftl");
            context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, lockedForm);
            return;
        }

        byte[] expectedBytes = Base64.getDecoder().decode(storedHash);
        byte[] actualBytes = sha256(salt + ":" + submitted);
        if (submitted.length() != 6 || !MessageDigest.isEqual(expectedBytes, actualBytes)) {
            authSession.setAuthNote(NOTE_ATTEMPTS, String.valueOf(attempts + 1));
            context.getEvent().error("invalid_email_otp");
            LOGGER.warning("SECUREPAM_EMAIL_OTP_FAILURE realm=" + context.getRealm().getName()
                    + " user=" + user.getUsername());
            Response retryForm = context.form()
                    .setAttribute("emailMasked", maskEmail(user.getEmail()))
                    .setError("Invalid email verification code.")
                    .createForm("email-otp.ftl");
            context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, retryForm);
            return;
        }

        clearNotes(authSession);
        context.success();
    }

    private boolean sendChallenge(AuthenticationFlowContext context, UserModel user, boolean forceNew) {
        RealmModel realm = context.getRealm();
        Map<String, String> smtp = realm.getSmtpConfig();
        if (smtp == null || smtp.get("host") == null || smtp.get("host").isBlank()) {
            Response unavailable = context.form()
                    .setAttribute("emailMasked", maskEmail(user.getEmail()))
                    .setError("Email OTP delivery is unavailable: realm SMTP settings are not configured.")
                    .createForm("email-otp.ftl");
            context.failureChallenge(AuthenticationFlowError.INTERNAL_ERROR, unavailable);
            return false;
        }

        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        long now = System.currentTimeMillis();
        long existingExpiry = parseLong(authSession.getAuthNote(NOTE_EXPIRY), 0L);
        if (!forceNew && authSession.getAuthNote(NOTE_HASH) != null && existingExpiry > now) {
            return true;
        }

        int num = RANDOM.nextInt(1_000_000);
        String code = String.format("%06d", num);
        byte[] saltBytes = new byte[16];
        RANDOM.nextBytes(saltBytes);
        String salt = Base64.getEncoder().encodeToString(saltBytes);
        String hash = Base64.getEncoder().encodeToString(sha256(salt + ":" + code));

        String subject = "SecurePAM Verification Code";
        String textBody = "Your SecurePAM email verification code is: " + code
                + "\n\nThis code expires in 5 minutes and is distinct from authenticator TOTP/WebAuthn.";
        String htmlBody = "<p>Your SecurePAM email verification code is: <strong>" + code + "</strong></p>"
                + "<p>This code expires in 5 minutes.</p>";

        try {
            EmailSenderProvider sender = context.getSession().getProvider(EmailSenderProvider.class);
            sender.send(smtp, user, subject, textBody, htmlBody);
        } catch (EmailException ex) {
            LOGGER.warning("Failed to send SecurePAM Email OTP via configured SMTP: " + ex.getMessage());
            Response failForm = context.form()
                    .setAttribute("emailMasked", maskEmail(user.getEmail()))
                    .setError("Could not send verification email via configured SMTP server.")
                    .createForm("email-otp.ftl");
            context.failureChallenge(AuthenticationFlowError.INTERNAL_ERROR, failForm);
            return false;
        }

        authSession.setAuthNote(NOTE_SALT, salt);
        authSession.setAuthNote(NOTE_HASH, hash);
        authSession.setAuthNote(NOTE_EXPIRY, String.valueOf(now + OTP_TTL_MS));
        authSession.setAuthNote(NOTE_ATTEMPTS, "0");
        authSession.setAuthNote(NOTE_SENT_AT, String.valueOf(now));
        return true;
    }

    private static void clearNotes(AuthenticationSessionModel authSession) {
        authSession.removeAuthNote(NOTE_HASH);
        authSession.removeAuthNote(NOTE_SALT);
        authSession.removeAuthNote(NOTE_EXPIRY);
        authSession.removeAuthNote(NOTE_ATTEMPTS);
        authSession.removeAuthNote(NOTE_SENT_AT);
    }

    private static long parseLong(String v, long fallback) {
        if (v == null || v.isBlank()) {
            return fallback;
        }
        try {
            return Long.parseLong(v);
        } catch (NumberFormatException ignored) {
            return fallback;
        }
    }

    private static byte[] sha256(String input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String maskEmail(String email) {
        int at = email.indexOf('@');
        if (at <= 1) {
            return "***" + (at >= 0 ? email.substring(at) : "");
        }
        return email.charAt(0) + "***" + email.substring(at - 1);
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
        // Distinct from CONFIGURE_TOTP / WebAuthn: email OTP relies on verified user email.
    }

    @Override
    public void close() {
        // Stateless.
    }
}
