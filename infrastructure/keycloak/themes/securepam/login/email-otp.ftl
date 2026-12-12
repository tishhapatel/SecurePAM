<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Email Verification — SecurePAM</title>
  <link rel="stylesheet" href="${url.resourcesPath}/css/securepam.css" />
</head>
<body class="sp-body">
  <main class="sp-card">
    <div class="sp-brand">
      <div class="sp-logo" aria-hidden="true">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
          <path d="m9 12 2 2 4-4"></path>
        </svg>
      </div>
      <div>
        <div class="sp-brand-title">SecurePAM</div>
        <div class="sp-brand-sub">Risk-Adaptive Privileged Access Management</div>
      </div>
    </div>

    <h1 class="sp-heading">Email Verification</h1>
    <#if maskedEmail?has_content>
      <p class="sp-desc">
        Enter the 6-digit verification code sent to
        <span class="sp-email-pill">${maskedEmail}</span>.
      </p>
    <#else>
      <p class="sp-desc">Verify your identity to continue to SecurePAM.</p>
    </#if>

    <#if otpErrorMessage?has_content>
      <div class="sp-alert sp-alert-error" role="alert">${otpErrorMessage}</div>
    </#if>

    <#if infoMessage?has_content>
      <div class="sp-alert sp-alert-info" role="status">${infoMessage}</div>
    </#if>

    <#if !(hideInputs?? && hideInputs)>
      <form id="sp-otp-form" action="${url.loginAction}" method="post" autocomplete="off">
        <label class="sp-label" for="otp">6-Digit Verification Code</label>
        <input
          id="otp"
          name="otp"
          type="text"
          inputmode="numeric"
          pattern="[0-9]{6}"
          maxlength="6"
          autocomplete="one-time-code"
          placeholder="000000"
          class="sp-otp-input"
          autofocus
          required
        />
        <button type="submit" class="sp-btn-primary">Verify Code</button>
      </form>
    </#if>

    <div class="sp-actions">
      <#if !(hideInputs?? && hideInputs)>
        <form action="${url.loginAction}" method="post" style="margin:0;">
          <input type="hidden" name="resend" value="true" />
          <button
            id="sp-resend-btn"
            type="submit"
            class="sp-btn-secondary"
            data-cooldown="${resendCooldownSeconds!0}"
            <#if (resendCooldownSeconds!0) gt 0>disabled</#if>
          >
            <#if (resendCooldownSeconds!0) gt 0>
              Resend code (${resendCooldownSeconds}s)
            <#else>
              Resend code
            </#if>
          </button>
        </form>
      </#if>

      <form action="${url.loginAction}" method="post" style="margin:0;">
        <input type="hidden" name="restart" value="true" />
        <button type="submit" class="sp-btn-link">&larr; Return to login</button>
      </form>
    </div>

    <p class="sp-footnote">
      Codes expire after 5 minutes and can only be used once. Never share your verification code.
    </p>
  </main>

  <script>
    (function () {
      var input = document.getElementById('otp');
      if (input) {
        input.addEventListener('input', function () {
          input.value = input.value.replace(/\D/g, '').slice(0, 6);
        });
      }
      var btn = document.getElementById('sp-resend-btn');
      if (!btn) return;
      var remaining = parseInt(btn.getAttribute('data-cooldown') || '0', 10);
      if (remaining > 0) {
        btn.disabled = true;
        var timer = setInterval(function () {
          remaining -= 1;
          if (remaining <= 0) {
            clearInterval(timer);
            btn.disabled = false;
            btn.textContent = 'Resend code';
          } else {
            btn.textContent = 'Resend code (' + remaining + 's)';
          }
        }, 1000);
      }
    })();
  </script>
</body>
</html>
