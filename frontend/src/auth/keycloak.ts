import Keycloak from 'keycloak-js';

export interface KeycloakRuntimeConfig {
  base_url?: string;
  auth_url?: string;
  realm?: string;
  client_id?: string;
}

const defaultConfig = {
  url: import.meta.env.VITE_KEYCLOAK_URL || 'http://localhost:8080',
  realm: import.meta.env.VITE_KEYCLOAK_REALM || 'securepam',
  clientId: import.meta.env.VITE_KEYCLOAK_CLIENT_ID || 'securepam-app',
};

let instance: Keycloak = new Keycloak(defaultConfig);

export function configureKeycloak(cfg: KeycloakRuntimeConfig): Keycloak {
  const derivedUrl = cfg.base_url || (cfg.auth_url ? cfg.auth_url.split('/realms/')[0] : undefined);
  const nextUrl = derivedUrl || defaultConfig.url;
  const nextRealm = cfg.realm || defaultConfig.realm;
  const nextClientId = cfg.client_id || defaultConfig.clientId;
  instance = new Keycloak({
    url: nextUrl,
    realm: nextRealm,
    clientId: nextClientId,
  });
  return instance;
}

const keycloakProxy = new Proxy({} as Keycloak, {
  get(_target, prop) {
    const value = Reflect.get(instance, prop, instance);
    return typeof value === 'function' ? value.bind(instance) : value;
  },
  set(_target, prop, value) {
    return Reflect.set(instance, prop, value, instance);
  },
});

export default keycloakProxy;
