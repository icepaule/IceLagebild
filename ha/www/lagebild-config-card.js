// Zeigt den Konfig-Editor (Add-on) als Ansicht im Dashboard. Nutzt die Ingress-Sitzung des angemeldeten Admins,
// so wie es Home Assistant fuer die Add-on-Seiten selbst tut.
class LagebildConfigCard extends HTMLElement {
  setConfig(config) { this.addon = config.addon || "local_lagebild_config"; }
  set hass(hass) { this._hass = hass; if (!this._started) { this._started = true; this.start(); } }
  api(endpoint, method, data) { return this._hass.callWS({ type: "supervisor/api", endpoint, method, data }); }
  async session() {
    const { session } = await this.api("/ingress/session", "post");
    const secure = location.protocol === "https:" ? ";Secure" : "";
    document.cookie = `ingress_session=${session};path=/api/hassio_ingress/;SameSite=Strict${secure}`;
    this._session = session;
  }
  async start() {
    try {
      await this.session();
      const info = await this.api(`/addons/${this.addon}/info`, "get");
      const frame = document.createElement("iframe");
      frame.src = info.ingress_url;
      frame.title = "Lagebild Konfiguration";
      frame.style.cssText = "width:100%;height:calc(100vh - var(--header-height, 56px) - 16px);border:0;background:#f3f4f6";
      this.replaceChildren(frame);
      this._timer = setInterval(() => this.keepAlive(), 60000);
    } catch (e) {
      this.textContent = "Editor nicht erreichbar (nur für Administratoren, Add-on muss laufen): " + (e.message || e.code || e);
    }
  }
  async keepAlive() {
    if (!this.isConnected) return;
    try { await this.api("/ingress/validate_session", "post", { session: this._session }); }
    catch (e) { await this.session(); }
  }
  connectedCallback() { if (this._started && !this._timer) this._timer = setInterval(() => this.keepAlive(), 60000); }
  disconnectedCallback() { clearInterval(this._timer); this._timer = null; }
  getCardSize() { return 12; }
}
if (!customElements.get("lagebild-config-card")) customElements.define("lagebild-config-card", LagebildConfigCard);
