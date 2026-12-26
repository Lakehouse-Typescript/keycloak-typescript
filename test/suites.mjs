import { jwtGrantContract } from './jwt-grant-contract.mjs';
import { downscopeContract } from './downscope-contract.mjs';
import { exchangePolicyContract } from './exchange-policy-contract.mjs';
import { uriPolicyContract } from './uri-policy-contract.mjs';
import { nodeManagementContract } from './node-management-contract.mjs';
import { trustedHostsContract } from './trusted-hosts-contract.mjs';
import { policyIdentityContract } from './policy-identity-contract.mjs';
import { flowPolicyContract } from './flow-policy-contract.mjs';
import { assuranceContract } from './assurance-contract.mjs';
import { subflowContract } from './subflow-contract.mjs';
import { conditionalFlowContract } from './conditional-flow-contract.mjs';
import { clientFlowContract } from './client-flow-contract.mjs';
import { attributesContract } from './authorization-attributes-contract.mjs';
import { ownerContract } from './uma-owner-contract.mjs';
import { permissionAdminContract } from './permission-admin-contract.mjs';
import { limitsContract } from './uma-limits-contract.mjs';
import { selectionContract } from './uma-selection-contract.mjs';
import { umaAudienceContract } from './uma-audience-contract.mjs';
import { rotationContract } from './refresh-rotation-contract.mjs';
import { umaClaimsContract } from './uma-claims-contract.mjs';
import { sharingContract } from './sharing-contract.mjs';
import { pairwiseContract } from './pairwise-contract.mjs';
import { lightweightContract } from './lightweight-contract.mjs';
import { dpopContract } from './dpop-contract.mjs';
import { clientAssertionContract } from './client-assertion-contract.mjs';
import { implicitContract } from './implicit-contract.mjs';
import { authorizationResponseContract } from './authorization-response-contract.mjs';
import { requestObjectContract } from './request-object-contract.mjs';
import { sessionMapperContract } from './session-mapper-contract.mjs';
import { roleMethodContract } from './role-method-contract.mjs';
import { catalogContract } from './mapper-catalog-contract.mjs';
import { requestedClaimsContract } from './requested-claims-contract.mjs';
import { parContract } from './par-contract.mjs';
import { accountLogoutContract } from './account-logout-contract.mjs';
import { brokerLogoutContract } from './broker-logout-contract.mjs';
import { frontchannelContract } from './frontchannel-contract.mjs';
import { browserLogoutContract } from './browser-logout-contract.mjs';
import { sessionFrameContract } from './session-frame-contract.mjs';
import { sessionTimeoutContract } from './session-timeout-contract.mjs';
import { clientStateContract } from './client-state-contract.mjs';
import { accountStateContract } from './account-state-contract.mjs';
import { workflowContract } from './workflow-contract.mjs';
import { clusterContract } from './cluster-contract.mjs';
import { providerMetadataContract } from './provider-metadata-contract.mjs';
import { clientPolicyContract } from './client-policy-contract.mjs';
import { registrationContract } from './registration-contract.mjs';
import { transferContract } from './transfer-contract.mjs';
import { profileContract } from './profile-contract.mjs';
import { evaluationContract } from './evaluation-contract.mjs';
import { offlineContract } from './offline-contract.mjs';
import { consentContract } from './consent-contract.mjs';
import { encryptionContract } from './encryption-contract.mjs';
import { keyContract } from './key-contract.mjs';
import { policyContract } from './policy-contract.mjs';
import { authorizationContract } from './authorization-contract.mjs';
import { descriptorContract } from './saml-descriptor-contract.mjs';
import { samlMapperContract } from './saml-mapper-contract.mjs';
import { samlContextContract } from './saml-context-contract.mjs';
import { samlEncryptionContract } from './saml-encryption-contract.mjs';
import { samlRedirectContract } from './saml-redirect-contract.mjs';
import { samlArtifactContract } from './saml-artifact-contract.mjs';
import { samlContract } from './saml-contract.mjs';
import { federationContract } from './federation-contract.mjs';
import { providerContract } from './provider-contract.mjs';
import { invitationContract } from './invitation-contract.mjs';
import { emailContract } from './email-contract.mjs';
import { flowContract } from './flow-contract.mjs';
import { contract } from './contract.mjs';
import { adminContract } from './admin-contract.mjs';
import { directoryContract } from './directory-contract.mjs';
import { organizationContract } from './organization-contract.mjs';
import { eventContract } from './event-contract.mjs';

export const suites = new Map([
  ['Workflow administration and scheduled execution', workflowContract],
  ['Application node management and hostname policies', nodeManagementContract],
  ['Cluster registration, revocation and credential administration', clusterContract],
  ['Identity provider discovery, key reload, mapper types and SAML export', providerMetadataContract],
  ['Client policy profiles, enforcement and secret rotation', clientPolicyContract],
  ['Client URI patterns, authorization parameters and refresh responses', uriPolicyContract],
  ['Token exchange subject claim policies', exchangePolicyContract],
  ['Token exchange scope restrictions', downscopeContract],
  ['JWT authorization with linked users and identity provider policies', jwtGrantContract],
  ['Dynamic OpenID Connect and Keycloak client registration', registrationContract],
  ['Client source hosts and trusted registration domains', trustedHostsContract],
  ['Realm transfer and group paths', transferContract],
  ['Declarative user profiles and account attribute permissions', profileContract],
  ['Client scope evaluation, token previews and legacy client templates', evaluationContract],
  ['Pairwise subjects and dynamic registration', pairwiseContract],
  ['Lightweight access tokens and signed introspection', lightweightContract],
  ['DPoP sender-constrained tokens', dpopContract],
  ['JWT client authentication', clientAssertionContract],
  ['Implicit and hybrid authorization flows', implicitContract],
  ['JWT authorization response modes and encryption', authorizationResponseContract],
  ['Signed and encrypted authorization requests', requestObjectContract],
  ['Session state, nonce and Admin API audience mappers', sessionMapperContract],
  ['Role transformations and authentication method references', roleMethodContract],
  ['OIDC mapper catalog and group attribute inheritance', catalogContract],
  ['Requested claims and token response fields', requestedClaimsContract],
  ['Pushed authorization requests and client policy', parContract],
  ['OpenID Connect broker logout token validation', brokerLogoutContract],
  ['OpenID Connect front-channel logout registration and policy', frontchannelContract],
  ['OpenID Connect browser logout and confirmation', browserLogoutContract],
  ['Browser session discovery and iframe origin checks', sessionFrameContract],
  ['Online client session timeouts and token lifetimes', sessionTimeoutContract],
  ['Offline access and session management', offlineContract],
  ['Account session logout and event history', accountLogoutContract],
  ['Account disablement and session revocation', accountStateContract],
  ['Client and realm suspension', clientStateContract],
  ['User consent and account applications', consentContract],
  ['Client certificates and encrypted OpenID Connect responses', encryptionContract],
  ['Realm signing keys and provider rotation', keyContract],
  ['Authorization services with composed policies', policyContract],
  ['Authorization services and UMA protection', authorizationContract],
  ['Permission admin validation and representations', permissionAdminContract],
  ['UMA permission limits and metadata', limitsContract],
  ['UMA resource selectors and scope tickets', selectionContract],
  ['Nested claims and policy previews', attributesContract],
  ['UMA claims and signed subjects', umaClaimsContract],
  ['UMA owner policies', ownerContract],
  ['User-managed sharing and permission tickets', sharingContract],
  ['Refresh rotation across permission grants and client sessions', rotationContract],
  ['UMA audience mapping and introspection', umaAudienceContract],
  ['Signed SAML metadata and requested attributes', descriptorContract],
  ['SAML mapper catalog and assertion content', samlMapperContract],
  ['SAML requested authentication contexts', samlContextContract],
  ['SAML encryption and metadata round trip', samlEncryptionContract],
  ['SAML Redirect responses and signatures', samlRedirectContract],
  ['SAML artifact binding and SOAP resolution', samlArtifactContract],
  ['SAML client metadata, role scope and example response', samlContract],
  ['Keycloak admin client and OpenID Connect contract', contract],
  ['admin client round-trips role composites and nested groups', adminContract],
  ['directory, localization, scope, mapper and role lifecycles match the Admin REST API', directoryContract],
  ['organization group roles, membership lifecycle and scoped access and ID tokens', organizationContract],
  ['user and administrative event histories, filters and redaction', eventContract],
  ['authentication flow management and required actions', flowContract],
  ['client authentication flow overrides', clientFlowContract],
  ['conditional authentication rules', conditionalFlowContract],
  ['completed authentication subflows', subflowContract],
  ['Client roles, updater identity and policy modes', policyIdentityContract],
  ['Policy-selected authentication flows and requested levels', flowPolicyContract],
  ['Authentication assurance requests, mapping, grants and SSO', assuranceContract],
  ['SMTP configuration and account email delivery', emailContract],
  ['organization invitation delivery and lifecycle', invitationContract],
  ['identity provider settings, mappers and organization links', providerContract],
  ['federated identity administration and provider availability', federationContract],
]);
