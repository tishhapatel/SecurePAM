<#import "template.ftl" as layout>
<@layout.registrationLayout displayMessage=true; section>
    <#if section = "header">
        Email Verification Code
    <#elseif section = "form">
        <p style="margin-bottom: 1rem;">
            <#if emailMasked?? && emailMasked?has_content>
                Enter the 6-digit code sent to <strong>${emailMasked}</strong>.
            <#else>
                Email OTP verification cannot proceed without a registered email address and realm SMTP configuration.
            </#if>
        </p>
        <form id="kc-email-otp-form" action="${url.loginAction}" method="post">
            <div class="${properties.kcFormGroupClass!}">
                <label for="emailCode" class="${properties.kcLabelClass!}">6-Digit Email Code</label>
                <input id="emailCode" name="emailCode" type="text" inputmode="numeric" pattern="[0-9]{6}"
                       autocomplete="one-time-code" autofocus class="${properties.kcInputClass!}" />
            </div>
            <div class="${properties.kcFormButtonsClass!}" style="margin-top: 1rem; display: flex; gap: 0.75rem;">
                <input class="${properties.kcButtonClass!} ${properties.kcButtonPrimaryClass!} ${properties.kcButtonLargeClass!}"
                       name="submit" type="submit" value="Verify Code" />
                <input class="${properties.kcButtonClass!} ${properties.kcButtonDefaultClass!} ${properties.kcButtonLargeClass!}"
                       name="resend" type="submit" value="Resend Code" formnovalidate />
            </div>
        </form>
    </#if>
</@layout.registrationLayout>
