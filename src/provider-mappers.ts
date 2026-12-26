// Adapted from Keycloak 26.8.4 identity provider mapper metadata (Apache-2.0).
const properties = [
  {
    name: 'claims',
    label: 'Claims',
    helpText:
      "Name and value of the claims to search for in token. You can reference nested claims using a '.', i.e. 'address.locality'. To use dot (.) literally, escape it with backslash (\\.)",
    type: 'Map',
  },
  {
    name: 'are.claim.values.regex',
    label: 'Regex Claim Values',
    helpText: 'If enabled claim values are interpreted as regular expressions.',
    type: 'boolean',
  },
  {
    name: 'group',
    label: 'Group',
    helpText: 'Group to assign the user to if claim is present.',
    type: 'Group',
  },
  {
    name: 'attribute',
    label: 'User Session Attribute',
    helpText: 'Name of user session attribute you want to hardcode',
    type: 'String',
  },
  {
    name: 'attribute.value',
    label: 'User Session Attribute Value',
    helpText: 'Value you want to hardcode',
    type: 'String',
  },
  {
    name: 'claim',
    label: 'Claim',
    helpText:
      "Name of claim to search for in token. You can reference nested claims using a '.', i.e. 'address.locality'. To use dot (.) literally, escape it with backslash (\\.)",
    type: 'String',
  },
  {
    name: 'user.attribute',
    label: 'User Attribute Name',
    helpText:
      'User attribute name to store claim.  Use username, email, lastName, and firstName to map to those predefined user properties.',
    type: 'UserProfileAttributeList',
  },
  {
    name: 'allow.nullable.property',
    label: 'Allow Nullable Property',
    helpText: 'If true, the property will be set to null when the claim is empty.',
    type: 'boolean',
    defaultValue: 'false',
  },
  {
    name: 'external.role',
    label: 'External role',
    helpText:
      'External role to check for.  To reference a client role the syntax is clientname.clientrole, i.e. myclient.myrole',
    type: 'String',
  },
  {
    name: 'role',
    label: 'Role',
    helpText:
      "Role to grant to user if external role is present.  Click 'Select Role' button to browse roles, or just type it in the textbox.  To reference a client role the syntax is clientname.clientrole, i.e. myclient.myrole",
    type: 'Role',
  },
  {
    name: 'role',
    label: 'Role',
    helpText:
      "Role to grant to user if claim is present. Click 'Select Role' button to browse roles, or just type it in the textbox. To reference a client role the syntax is clientname.clientrole, i.e. myclient.myrole",
    type: 'Role',
  },
  {
    name: 'role',
    label: 'Role',
    helpText:
      "Role to grant to user.  Click 'Select Role' button to browse roles, or just type it in the textbox.  To reference a client role the syntax is clientname.clientrole, i.e. myclient.myrole",
    type: 'Role',
  },
  { name: 'group', label: 'Group', helpText: 'Group to assign the user.', type: 'Group' },
  {
    name: 'claims',
    label: 'Claims',
    helpText:
      "Names and values of the claims to search for in the token. You can reference nested claims using a '.', i.e. 'address.locality'. To use dot (.) literally, escape it with backslash (\\.)",
    type: 'Map',
  },
  {
    name: 'are.claim.values.regex',
    label: 'Regex Claim Values',
    helpText: 'If enabled, claim values are interpreted as regular expressions.',
    type: 'boolean',
  },
  {
    name: 'claim.value',
    label: 'Claim Value',
    helpText:
      'Value the claim must have.  If the claim is an array, then the value must be contained in the array.',
    type: 'String',
  },
  {
    name: 'role',
    label: 'Role',
    helpText:
      "Role to grant to user if claim is present.  Click 'Select Role' button to browse roles, or just type it in the textbox.  To reference a client role the syntax is clientname.clientrole, i.e. myclient.myrole",
    type: 'Role',
  },
  {
    name: 'attribute',
    label: 'User Attribute',
    helpText: 'Name of user attribute you want to hardcode',
    type: 'UserProfileAttributeList',
  },
  {
    name: 'attribute.value',
    label: 'User Attribute Value',
    helpText: 'Value you want to hardcode',
    type: 'String',
  },
  {
    name: 'template',
    label: 'Template',
    helpText:
      "Template to use to format the username to import.  Substitutions are enclosed in ${}.  For example: '${ALIAS}.${CLAIM.sub}'.  ALIAS is the provider alias.  CLAIM.<NAME> references an ID or Access token claim. \nThe substitution can be converted to upper or lower case by appending |uppercase or |lowercase to the substituted value, e.g. '${CLAIM.sub | lowercase}",
    type: 'String',
    defaultValue: '${ALIAS}.${CLAIM.preferred_username}',
  },
  {
    name: 'target',
    label: 'Target',
    helpText:
      'Destination field for the mapper. LOCAL (default) means that the changes are applied to the username stored in local database upon user import. BROKER_ID and BROKER_USERNAME means that the changes are stored into the ID or username used for federation user lookup, respectively.',
    type: 'List',
    defaultValue: 'LOCAL',
    options: ['LOCAL', 'BROKER_ID', 'BROKER_USERNAME'],
  },
  {
    name: 'template',
    label: 'Template',
    helpText:
      "Template to use to format the username to import.  Substitutions are enclosed in ${}.  For example: '${ALIAS}.${NAMEID}'.  ALIAS is the provider alias.  NAMEID is that SAML name id assertion.  ATTRIBUTE.<NAME> references a SAML attribute where name is the attribute name or friendly name. \nThe substitution can be converted to upper or lower case by appending |uppercase or |lowercase to the substituted value, e.g. '${NAMEID | lowercase} \nLocal part of email can be extracted by appending |localpart to the substituted value, e.g. ${ATTRIBUTE.email | localpart}. If \"@\" is not part of the string, this conversion leaves the substitution untouched.",
    type: 'String',
    defaultValue: '${ALIAS}.${NAMEID}',
  },
  {
    name: 'attributes',
    label: 'Attributes',
    helpText:
      'Name and (regex) value of the attributes to search for in token.  The configured name of an attribute is searched in SAML attribute name and attribute friendly name fields. Every given attribute description must be met to set the role. If the attribute is an array, then the value must be contained in the array. If an attribute can be found several times, then one match is sufficient.',
    type: 'Map',
  },
  {
    name: 'are.attribute.values.regex',
    label: 'Regex Attribute Values',
    helpText: 'If enabled attribute values are interpreted as regular expressions.',
    type: 'boolean',
  },
  {
    name: 'role',
    label: 'Role',
    helpText:
      "Role to grant to user if all attributes are present. Click 'Select Role' button to browse roles, or just type it in the textbox. To reference a client role the syntax is clientname.clientrole, i.e. myclient.myrole",
    type: 'Role',
  },
  {
    name: 'attribute.xpath',
    label: 'Attribute XPath',
    helpText:
      'XPath expression to search for. All attributes are surrounded with a <root> element. Given prefixes and namespaces are preserved. Example: <root><myPrefix:Person xmlns:myPrefix="http://my.namespace/schema"><myPrefix:FirstName>John</myPrefix:FirstName>...</myPrefix:Person></root> or <root>Some attribute value of anyType</root>',
    type: 'String',
  },
  {
    name: 'attribute.name',
    label: 'Attribute Name',
    helpText:
      'Name of attribute to search for in assertion and apply XPath. You can leave this blank to try to apply XPath to all attributes or specify a friendly name instead.',
    type: 'String',
  },
  {
    name: 'attribute.friendly.name',
    label: 'Friendly Name',
    helpText:
      'Friendly name of attribute to search for in assertion. You can leave this blank to try to apply XPath to all attributes or specify a name instead.',
    type: 'String',
  },
  {
    name: 'user.attribute',
    label: 'User Attribute Name',
    helpText:
      'User attribute name to store XPath value. Use email, firstName, and lastName for e-mail, first and last name, respectively.',
    type: 'UserProfileAttributeList',
  },
  {
    name: 'attribute.name',
    label: 'Attribute Name',
    helpText:
      'Name of attribute to search for in assertion.  You can leave this blank and specify a friendly name instead.',
    type: 'String',
  },
  {
    name: 'attribute.friendly.name',
    label: 'Friendly Name',
    helpText:
      'Friendly name of attribute to search for in assertion.  You can leave this blank and specify a name instead.',
    type: 'String',
  },
  {
    name: 'attribute.name.format',
    label: 'Name Format',
    helpText:
      'Name format of attribute to specify in the RequestedAttribute element. Default to basic format.',
    type: 'List',
    defaultValue: 'ATTRIBUTE_FORMAT_BASIC',
    options: ['ATTRIBUTE_FORMAT_BASIC', 'ATTRIBUTE_FORMAT_URI', 'ATTRIBUTE_FORMAT_UNSPECIFIED'],
  },
  {
    name: 'user.attribute',
    label: 'User Attribute Name',
    helpText:
      'User attribute name to store saml attribute.  Use email, lastName, and firstName to map to those predefined user properties.',
    type: 'UserProfileAttributeList',
  },
  {
    name: 'attributes',
    label: 'Attributes',
    helpText:
      "Name and value of the attributes to search for in token. You can reference nested attributes using a '.', i.e. 'address.locality'. To use dot (.) literally, escape it with backslash (\\.)",
    type: 'Map',
  },
  {
    name: 'group',
    label: 'Group',
    helpText: 'Group to assign the user to if attribute is present.',
    type: 'Group',
  },
  {
    name: 'attribute.value',
    label: 'Attribute Value',
    helpText:
      'Value the attribute must have.  If the attribute is a list, then the value must be contained in the list.',
    type: 'String',
  },
].map((p) => ({ ...p, secret: false, readOnly: false, required: false }));
const types = [
  {
    id: 'oidc-advanced-group-idp-mapper',
    name: 'Advanced Claim to Group',
    category: 'Group Importer',
    helpText: 'If all claims exists, assign the user to the specified group.',
    properties: [0, 1, 2],
    providers: ['oidc', 'keycloak-oidc'],
  },
  {
    id: 'hardcoded-user-session-attribute-idp-mapper',
    name: 'Hardcoded User Session Attribute',
    category: 'Attribute Importer',
    helpText: 'When user is imported from provider, hardcode a value to a specific user session attribute.',
    properties: [3, 4],
    providers: ['oidc', 'keycloak-oidc', 'saml'],
  },
  {
    id: 'oidc-user-attribute-idp-mapper',
    name: 'Attribute Importer',
    category: 'Attribute Importer',
    helpText:
      'Import declared claim if it exists in ID, access token or the claim set returned by the user profile endpoint into the specified user property or attribute.',
    properties: [5, 6, 7],
    providers: ['oidc', 'keycloak-oidc'],
  },
  {
    id: 'keycloak-oidc-role-to-role-idp-mapper',
    name: 'External Role to Role',
    category: 'Role Importer',
    helpText:
      'Looks for an external role in a keycloak access token.  If external role exists, grant the user the specified realm or client role.',
    properties: [8, 9],
    providers: ['keycloak-oidc'],
  },
  {
    id: 'oidc-advanced-role-idp-mapper',
    name: 'Advanced Claim to Role',
    category: 'Role Importer',
    helpText: 'If all claims exists, grant the user the specified realm or client role.',
    properties: [0, 1, 10],
    providers: ['oidc', 'keycloak-oidc'],
  },
  {
    id: 'oidc-hardcoded-role-idp-mapper',
    name: 'Hardcoded Role',
    category: 'Role Importer',
    helpText: 'When user is imported from provider, hardcode a role mapping for it.',
    properties: [11],
    providers: ['oidc', 'keycloak-oidc', 'saml'],
  },
  {
    id: 'oidc-hardcoded-group-idp-mapper',
    name: 'Hardcoded Group',
    category: 'Group Importer',
    helpText: 'Assign the user to the specified group.',
    properties: [12],
    providers: ['oidc', 'keycloak-oidc', 'saml'],
  },
  {
    id: 'oidc-user-session-note-idp-mapper',
    name: 'User Session Note Mapper',
    category: 'User Session',
    helpText:
      "Add every matching claim to the user session note. This can be used together for instance with the 'User Session Note' protocol mapper configured for your client scope or client, so that claims for 3rd party IDPs would be available in the access token sent to your client application.",
    properties: [13, 14],
    providers: ['oidc', 'keycloak-oidc'],
  },
  {
    id: 'oidc-role-idp-mapper',
    name: 'Claim to Role',
    category: 'Role Importer',
    helpText: 'If a claim exists, grant the user the specified realm or client role.',
    properties: [5, 15, 16],
    providers: ['oidc', 'keycloak-oidc'],
  },
  {
    id: 'hardcoded-attribute-idp-mapper',
    name: 'Hardcoded Attribute',
    category: 'Attribute Importer',
    helpText: 'When user is imported from provider, hardcode a value to a specific user attribute.',
    properties: [17, 18],
    providers: ['oidc', 'keycloak-oidc', 'saml'],
  },
  {
    id: 'oidc-username-idp-mapper',
    name: 'Username Template Importer',
    category: 'Preprocessor',
    helpText: 'Format the username to import.',
    properties: [19, 20],
    providers: ['oidc', 'keycloak-oidc'],
  },
  {
    id: 'saml-username-idp-mapper',
    name: 'Username Template Importer',
    category: 'Preprocessor',
    helpText: 'Format the username to import.',
    properties: [21, 20],
    providers: ['saml'],
  },
  {
    id: 'saml-advanced-role-idp-mapper',
    name: 'Advanced Attribute to Role',
    category: 'Role Importer',
    helpText:
      'If the set of attributes exists and can be matched, grant the user the specified realm or client role.',
    properties: [22, 23, 24],
    providers: ['saml'],
  },
  {
    id: 'saml-xpath-attribute-idp-mapper',
    name: 'XPath Attribute Importer',
    category: 'Attribute Importer',
    helpText:
      'Extract text of a saml attribute via XPath expression and import into the specified user property or attribute.',
    properties: [25, 26, 27, 28],
    providers: ['saml'],
  },
  {
    id: 'saml-user-attribute-idp-mapper',
    name: 'Attribute Importer',
    category: 'Attribute Importer',
    helpText:
      'Import declared saml attribute if it exists in assertion into the specified user property or attribute.',
    properties: [29, 30, 31, 32, 7],
    providers: ['saml'],
  },
  {
    id: 'saml-advanced-group-idp-mapper',
    name: 'Advanced Attribute to Group',
    category: 'Group Importer',
    helpText: 'If all attributes exists, assign the user to the specified group.',
    properties: [33, 23, 34],
    providers: ['saml'],
  },
  {
    id: 'saml-role-idp-mapper',
    name: 'SAML Attribute to Role',
    category: 'Role Mapper',
    helpText: 'If an attribute exists, grant the user the specified realm or client role.',
    properties: [29, 30, 35, 11],
    providers: ['saml'],
  },
];
export function providerMapperTypes(provider: string) {
  return Object.fromEntries(
    types
      .filter((t) => t.providers.includes(provider))
      .map(({ providers, ...mapper }) => [
        mapper.id,
        { ...mapper, properties: mapper.properties.map((index) => properties[index]!) },
      ]),
  );
}
