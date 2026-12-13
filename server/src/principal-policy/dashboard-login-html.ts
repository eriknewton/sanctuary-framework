import { CONSOLE_FONT_FACE_CSS } from "../dashboard/design-fonts.js";
import {
  PAPER_INK_ROOT_TOKENS_CSS
} from "../dashboard/design-tokens.js";

// Emit this regex source inside an inline `<script>`. JSON.stringify escapes JS
// string syntax; escaping `<` separately prevents a future `</script>` sequence
// in the shared source from becoming an HTML parser break-out.

export function generateLoginHTML(options: { serverVersion: string }): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Sanctuary — Principal Dashboard</title>
  <style>
    /* v1.1 "paper/ink" design tokens. Must match PAPER_INK_ROOT_TOKENS_CSS in
       server/src/dashboard/design-tokens.ts, the canonical source for the
       paper/ink surfaces: the v1.1 board, the mobile view, the three posture
       pages, this login page, and the Fleet Switcher. The retired classic
       dashboard no longer supplies an independent palette.

       This page used to hand-copy a light-only subset here; that copy is gone,
       so the palette cannot drift on the login screen alone. The page moves
       with the shared constant: when the console palette and faces changed
       (2026-10-12) the login screen changed with them, and the bundled faces
       arrive through CONSOLE_FONT_FACE_CSS just above the tokens.

       This page intentionally does NOT emit THEME_BOOTSTRAP_SCRIPT, so nothing
       ever sets data-theme and the shared block's dark rules never match: the
       login screen renders light-only, exactly as before. Adding the bootstrap
       here would be a real visual change and belongs in its own change, not
       this one. */
    ${CONSOLE_FONT_FACE_CSS}
    ${PAPER_INK_ROOT_TOKENS_CSS}

    * {
      margin: 0;
      padding: 0;
      box-sizing: border-box;
    }

    body {
      font-family: var(--sans);
      font-size: var(--text-md);
      background-color: var(--paper);
      color: var(--ink);
      line-height: 1.45;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
    }

    .login-container {
      width: 100%;
      max-width: 400px;
      padding: 20px;
    }

    .login-card {
      background-color: var(--surface);
      border: 1px solid var(--rule);
      border-radius: var(--rad-lg);
      padding: 40px 32px;
      box-shadow: var(--shadow);
    }

    .login-header {
      display: flex;
      align-items: center;
      gap: 12px;
      margin-bottom: 32px;
    }

    .logo {
      font-family: var(--serif);
      font-size: 24px;
      font-weight: 500;
      color: var(--ink);
    }

    .logo-text {
      display: flex;
      flex-direction: column;
    }

    .logo-text .title {
      font-family: var(--serif);
      font-size: var(--text-lg);
      font-weight: 500;
      letter-spacing: -0.3px;
    }

    .logo-text .version {
      display: inline-block;
      align-self: flex-start;
      margin-top: 4px;
      padding: 2px 8px;
      border: 1px solid var(--rule);
      border-radius: 12px;
      background: var(--surface-2);
      font-family: var(--mono);
      font-size: var(--text-xs);
      color: var(--ink-3);
    }

    .form-group {
      margin-bottom: 24px;
    }

    label {
      display: block;
      font-family: var(--sans);
      font-size: var(--text-md);
      font-weight: 500;
      margin-bottom: 8px;
      color: var(--ink);
    }

    input[type="text"],
    input[type="password"] {
      width: 100%;
      padding: 10px 12px;
      background-color: var(--surface);
      border: 1px solid var(--rule);
      border-radius: var(--rad);
      color: var(--ink);
      font-size: var(--text-md);
      font-family: var(--mono);
      transition: border-color 0.15s;
    }

    input[type="text"]::placeholder,
    input[type="password"]::placeholder {
      /* --ink-4 never carries text a person reads; a placeholder is read,
         so it takes the tertiary text color. */
      color: var(--ink-3);
    }

    input[type="text"]:focus,
    input[type="password"]:focus {
      outline: 2px solid var(--ink-3);
      outline-offset: 1px;
      border-color: var(--ink-3);
    }

    .error-message {
      display: none;
      background-color: var(--rust-bg);
      border: 1px solid var(--rust);
      color: var(--rust);
      padding: 12px;
      border-radius: var(--rad);
      font-size: var(--text-base);
      margin-bottom: 20px;
    }

    .error-message.show {
      display: block;
    }

    button {
      width: 100%;
      padding: 8px 18px;
      background-color: var(--ink);
      color: var(--paper);
      border: 1px solid var(--ink);
      border-radius: var(--rad);
      font-family: var(--sans);
      font-size: var(--text-base);
      font-weight: 500;
      cursor: pointer;
      transition: background-color 0.15s, border-color 0.15s;
    }

    button:hover {
      background-color: var(--ink-2);
      border-color: var(--ink-2);
    }

    button:active {
      background-color: var(--ink-2);
    }

    button:disabled {
      background-color: var(--surface-2);
      border-color: var(--rule);
      color: var(--ink-4);
      cursor: not-allowed;
      opacity: 0.7;
    }

    button:focus-visible {
      outline: 2px solid var(--ink-3);
      outline-offset: 2px;
    }

    .info-text {
      font-size: var(--text-sm);
      color: var(--ink-3);
      margin-top: 16px;
      text-align: center;
    }
  </style>
</head>
<body>
  <div class="login-container">
    <div class="login-card">
      <div class="login-header">
        <div class="logo">◆</div>
        <div class="logo-text">
          <div class="title">SANCTUARY</div>
          <div class="version">v${options.serverVersion}</div>
        </div>
      </div>

      <div id="error-message" class="error-message"></div>

      <form id="login-form">
        <div class="form-group">
          <label for="auth-token">Auth Token</label>
          <input
            type="text"
            id="auth-token"
            name="token"
            placeholder="Paste your session token..."
            autocomplete="off"
            spellcheck="false"
            required
          />
        </div>

        <button type="submit" id="login-button">Open Dashboard</button>
      </form>

      <div class="info-text">
        Session tokens expire after 1 hour of inactivity
      </div>
    </div>
  </div>

  <script>
    const loginForm = document.getElementById('login-form');
    const authTokenInput = document.getElementById('auth-token');
    const errorMessage = document.getElementById('error-message');
    const loginButton = document.getElementById('login-button');

    loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const token = authTokenInput.value.trim();

      if (!token) {
        showError('Token is required');
        return;
      }

      loginButton.disabled = true;
      loginButton.textContent = 'Verifying...';
      errorMessage.classList.remove('show');

      try {
        const response = await fetch('/auth/session', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Authorization': 'Bearer ' + token,
          },
          body: JSON.stringify({ token }),
        });

        if (response.ok) {
          const data = await response.json();
          // Live credential fallback: the board client (dashboard/v1_1/client.ts)
          // and the legacy /v1.0 board read sessionStorage.authToken as their API
          // bearer under loopback auto-auth. Not dead; keep it.
          sessionStorage.setItem('authToken', token);
          window.location.href = '/'; // Dashboard is served at root path
        } else if (response.status === 401) {
          // Client-only hardening: clear any stale session cookie so a
          // previously valid login cannot mask a just-rejected token.
          document.cookie = 'sanctuary_session=; Max-Age=0; Path=/';
          showError('Invalid token. Please check and try again.');
        } else {
          showError('Authentication failed. Please try again.');
        }
      } catch (err) {
        showError('Connection error. Please check your network.');
      } finally {
        loginButton.disabled = false;
        loginButton.textContent = 'Open Dashboard';
      }
    });

    function showError(message) {
      errorMessage.textContent = message;
      errorMessage.classList.add('show');
    }

    authTokenInput.addEventListener('input', () => {
      errorMessage.classList.remove('show');
    });
  </script>
</body>
</html>`;
}
