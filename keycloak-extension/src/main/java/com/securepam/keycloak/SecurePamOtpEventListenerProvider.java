package com.securepam.keycloak;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.logging.Logger;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;

public class SecurePamOtpEventListenerProvider
        implements EventListenerProvider {

    private static final Logger LOGGER =
            Logger.getLogger(SecurePamOtpEventListenerProvider.class.getName());
    private static final HttpClient HTTP_CLIENT =
            HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();

    @Override
    public void onEvent(Event event) {
        if (event == null || event.getType() == null) {
            return;
        }

        EventType type = event.getType();

        // Real-time MFA enrollment / removal synchronization
        if (type == EventType.UPDATE_TOTP || type == EventType.REMOVE_TOTP) {
            LOGGER.info(
                "SECUREPAM_MFA_STATE_CHANGE"
                + " type=" + type.name()
                + " eventId=" + safe(event.getId())
                + " time=" + event.getTime()
                + " clientId=" + safe(event.getClientId())
            );
            pushWebhookAsync(event, type.name(), "", "");
            return;
        }

        if (type != EventType.LOGIN_ERROR) {
            return;
        }

        if (!"invalid_user_credentials".equals(event.getError())) {
            return;
        }

        Map<String, String> details = event.getDetails();

        if (details == null
                || details.get("selected_credential_id") == null
                || details.get("selected_credential_id").isBlank()) {
            return;
        }

        LOGGER.warning(
            "SECUREPAM_MFA_FAILURE"
            + " eventId=" + safe(event.getId())
            + " time=" + event.getTime()
            + " clientId=" + safe(event.getClientId())
        );

        pushWebhookAsync(
            event,
            "LOGIN_ERROR",
            "invalid_user_credentials",
            details.get("selected_credential_id")
        );
    }

    private static void pushWebhookAsync(
            Event event,
            String eventType,
            String errorCode,
            String selectedCredentialId) {
        String webhookUrl = System.getenv("SECUREPAM_WEBHOOK_URL");
        String webhookSecret = System.getenv("SECUREPAM_WEBHOOK_SECRET");
        if (webhookUrl == null || webhookUrl.isBlank()
                || webhookSecret == null || webhookSecret.isBlank()) {
            return;
        }
        try {
            String ts = String.valueOf(Instant.now().getEpochSecond());
            String json = String.format(
                "{\"id\":\"%s\",\"type\":\"%s\",\"error\":\"%s\",\"realmId\":\"%s\",\"userId\":\"%s\",\"clientId\":\"%s\",\"ipAddress\":\"%s\",\"time\":%d,\"details\":{\"selected_credential_id\":\"%s\"}}",
                escapeJson(safe(event.getId())),
                escapeJson(safe(eventType)),
                escapeJson(safe(errorCode)),
                escapeJson(safe(event.getRealmId())),
                escapeJson(safe(event.getUserId())),
                escapeJson(safe(event.getClientId())),
                escapeJson(safe(event.getIpAddress())),
                event.getTime(),
                escapeJson(safe(selectedCredentialId))
            );
            String sig = hmacSha256Hex(webhookSecret, ts + "." + json);
            HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(webhookUrl))
                .timeout(Duration.ofSeconds(5))
                .header("Content-Type", "application/json")
                .header("X-SecurePAM-Timestamp", ts)
                .header("X-SecurePAM-Signature", "sha256=" + sig)
                .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                .build();
            CompletableFuture<HttpResponse<Void>> fut =
                HTTP_CLIENT.sendAsync(req, HttpResponse.BodyHandlers.discarding());
            fut.exceptionally(ex -> {
                LOGGER.warning("SECUREPAM_WEBHOOK_FAILED: " + ex.getClass().getSimpleName());
                return null;
            });
        } catch (Exception ex) {
            LOGGER.warning("SECUREPAM_WEBHOOK_ERROR: " + ex.getClass().getSimpleName());
        }
    }

    private static String hmacSha256Hex(String secret, String message) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] digest = mac.doFinal(message.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private static String escapeJson(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    @Override
    public void onEvent(AdminEvent event, boolean includeRepresentation) {
        // This listener does not process administrative events.
    }

    @Override
    public void close() {
        // No resources to release.
    }

    private static String safe(String value) {
        return value == null ? "" : value.replaceAll("[\\r\\n]", "");
    }
}
