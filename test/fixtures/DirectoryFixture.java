import com.unboundid.ldap.listener.InMemoryDirectoryServer;
import com.unboundid.ldap.listener.InMemoryDirectoryServerConfig;
import com.unboundid.ldap.listener.InMemoryListenerConfig;
import com.unboundid.util.ssl.KeyStoreKeyManager;
import com.unboundid.util.ssl.SSLUtil;
import com.unboundid.ldap.sdk.schema.Schema;
import com.unboundid.ldap.listener.interceptor.InMemoryInterceptedSearchRequest;
import com.unboundid.ldap.listener.interceptor.InMemoryOperationInterceptor;
import com.unboundid.ldap.sdk.DN;
import com.unboundid.ldap.sdk.Filter;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldap.sdk.ResultCode;
import com.unboundid.ldap.sdk.SearchScope;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetAddress;

class DirectoryFixture {
    // UnboundID has no AD transitive matching rule. Expand just that filter on the server
    // and let the SDK apply all other predicates, the search base, scope and paging.
    private static final class InChain extends InMemoryOperationInterceptor {
        InMemoryDirectoryServer directory;

        @Override
        public void processSearchRequest(InMemoryInterceptedSearchRequest operation) throws LDAPException {
            var request = operation.getRequest();
            var filter = expand(request.getFilter());
            if (filter != request.getFilter()) {
                var copy = request.duplicate();
                copy.setFilter(filter);
                operation.setRequest(copy);
            }
        }

        private Filter expand(Filter filter) throws LDAPException {
            byte type = filter.getFilterType();
            if (type == Filter.FILTER_TYPE_AND || type == Filter.FILTER_TYPE_OR) {
                var parts = filter.getComponents().clone();
                boolean changed = false;
                for (int i = 0; i < parts.length; i++) {
                    var next = expand(parts[i]);
                    changed |= next != parts[i];
                    parts[i] = next;
                }
                if (!changed) return filter;
                return type == Filter.FILTER_TYPE_AND ? Filter.createANDFilter(parts) : Filter.createORFilter(parts);
            }
            if (type != Filter.FILTER_TYPE_EXTENSIBLE_MATCH ||
                !"1.2.840.113556.1.4.1941".equals(filter.getMatchingRuleID())) return filter;

            var attribute = filter.getAttributeName();
            boolean reverse = "memberOf".equalsIgnoreCase(attribute);
            if (!reverse && !"member".equalsIgnoreCase(attribute) && !"uniqueMember".equalsIgnoreCase(attribute))
                throw new LDAPException(ResultCode.INAPPROPRIATE_MATCHING, "Unsupported chain attribute");
            var link = reverse ? "member" : attribute;
            var edges = new HashMap<DN, List<DN>>();
            for (var group : directory.search("dc=example,dc=org", SearchScope.SUB,
                    Filter.createPresenceFilter(link), link).getSearchEntries()) {
                var parent = group.getParsedDN();
                for (var value : group.getAttributeValues(link)) {
                    var child = new DN(value);
                    edges.computeIfAbsent(reverse ? parent : child, key -> new ArrayList<>())
                        .add(reverse ? child : parent);
                }
            }
            var pending = new ArrayDeque<DN>();
            var seen = new HashSet<DN>();
            var results = new ArrayList<Filter>();
            pending.add(new DN(filter.getAssertionValue()));
            while (!pending.isEmpty()) {
                for (var dn : edges.getOrDefault(pending.remove(), List.of())) {
                    if (!seen.add(dn)) continue;
                    pending.add(dn);
                    var entry = directory.getEntry(dn.toString(), "entryUUID");
                    if (entry != null)
                        results.add(Filter.createEqualityFilter("entryUUID", entry.getAttributeValue("entryUUID")));
                }
            }
            return results.isEmpty() ? Filter.createNOTFilter(Filter.createPresenceFilter("objectClass"))
                : Filter.createORFilter(results);
        }
    }

    public static void main(String[] args) throws Exception {
        var config = new InMemoryDirectoryServerConfig("dc=example,dc=org");
        // Give the test identifiers octet-string equality rules, including in binary search filters.
        var extra = "dn: cn=schema\n" +
            "attributeTypes: ( 1.3.6.1.4.1.32473.1 NAME 'objectGUID' EQUALITY octetStringMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.40 SINGLE-VALUE )\n" +
            "attributeTypes: ( 1.3.6.1.4.1.32473.2 NAME 'guid' EQUALITY octetStringMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.40 SINGLE-VALUE )\n" +
            "attributeTypes: ( 1.3.6.1.4.1.32473.3 NAME 'userAccountControl' EQUALITY integerMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 SINGLE-VALUE )\n" +
            "attributeTypes: ( 1.3.6.1.4.1.32473.5 NAME 'whenCreated' EQUALITY generalizedTimeMatch ORDERING generalizedTimeOrderingMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.24 SINGLE-VALUE )\n" +
            "attributeTypes: ( 1.3.6.1.4.1.32473.6 NAME 'whenChanged' EQUALITY generalizedTimeMatch ORDERING generalizedTimeOrderingMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.24 SINGLE-VALUE )\n" +
            "objectClasses: ( 1.3.6.1.4.1.32473.7 NAME 'group' SUP top STRUCTURAL MUST cn MAY ( member $ description ) )\n" +
            "objectClasses: ( 1.3.6.1.4.1.32473.4 NAME 'directoryIdentity' SUP top AUXILIARY MAY ( objectGUID $ guid $ userAccountControl $ whenCreated $ whenChanged ) )\n";
        config.setSchema(Schema.mergeSchemas(Schema.getDefaultStandardSchema(),
            Schema.getSchema(new ByteArrayInputStream(extra.getBytes(StandardCharsets.UTF_8)))));
        var address = InetAddress.getByName("127.0.0.1");
        String tls = System.getenv("TEST_TLS");
        if (tls == null) {
            config.setListenerConfigs(InMemoryListenerConfig.createLDAPConfig("loopback", address, 0, null));
        } else {
            var ssl = new SSLUtil(new KeyStoreKeyManager(System.getenv("TEST_KEYSTORE"),
                System.getenv("TEST_READER").toCharArray(), "PKCS12", null), null);
            config.setListenerConfigs(tls.equals("ldaps")
                ? InMemoryListenerConfig.createLDAPSConfig("loopback", address, 0, ssl.createSSLServerSocketFactory(), null)
                : InMemoryListenerConfig.createLDAPConfig("loopback", address, 0, ssl.createSSLSocketFactory()));
        }
        config.addAdditionalBindCredentials("cn=reader,dc=example,dc=org", System.getenv("TEST_READER"));
        var chains = new InChain();
        config.addInMemoryOperationInterceptor(chains);
        var server = new InMemoryDirectoryServer(config);
        chains.directory = server;
        server.startListening();
        try {
            server.add("dn: dc=example,dc=org", "objectClass: domain", "dc: example");
            server.add("dn: ou=people,dc=example,dc=org", "objectClass: organizationalUnit", "ou: people");
            server.add("dn: ou=identities,dc=example,dc=org", "objectClass: organizationalUnit", "ou: identities");
            server.add("dn: uid=iris,ou=identities,dc=example,dc=org", "objectClass: inetOrgPerson",
                "objectClass: directoryIdentity", "uid: iris", "cn: Iris", "sn: Lane", "mail: iris@example.org",
                "objectGUID:: ABEiM0RVZneImaq7zN3u/w==", "guid:: ABEiM0RVZneImaq7zN3u/w==",
                "whenCreated: 20000101000000.0Z", "whenChanged: 20010101000000.0Z",
                "jpegPhoto:: AP8QgA==", "userAccountControl: 512", "userPassword: " + System.getenv("TEST_USER"));
            for (String name : new String[]{"river", "sky"}) {
                server.add("dn: uid=" + name + ",ou=people,dc=example,dc=org",
                    "objectClass: inetOrgPerson", "uid: " + name, "cn: " + name + " Example",
                    "givenName: " + name, "sn: Example", "mail: " + name + "@example.org",
                    "userPassword: " + System.getenv("TEST_USER"));
            }
            for (String unit : new String[]{"teams", "clubs", "grants"}) {
                server.add("dn: ou=" + unit + ",dc=example,dc=org", "objectClass: organizationalUnit", "ou: " + unit);
            }
            server.add("dn: cn=research,ou=teams,dc=example,dc=org", "objectClass: groupOfNames",
                "cn: research", "description: Research division", "member: cn=analysis,ou=teams,dc=example,dc=org");
            server.add("dn: cn=analysis,ou=teams,dc=example,dc=org", "objectClass: groupOfNames",
                "cn: analysis", "description: Data analysts", "member: uid=river,ou=people,dc=example,dc=org");
            server.add("dn: cn=outdoors,ou=clubs,dc=example,dc=org", "objectClass: groupOfNames",
                "cn: outdoors", "member: uid=river,ou=people,dc=example,dc=org");
            for (String role : new String[]{"editor", "viewer", "publish", "orientation"}) {
                String member = role.equals("viewer") ? "sky" : "river";
                server.add("dn: cn=" + role + ",ou=grants,dc=example,dc=org", "objectClass: groupOfNames",
                    "cn: " + role, "description: " + member, "member: uid=" + member + ",ou=people,dc=example,dc=org");
            }
            server.add("dn: cn=collaborator,ou=grants,dc=example,dc=org", "objectClass: groupOfNames",
                "cn: collaborator", "member: uid=river,ou=people,dc=example,dc=org", "member: uid=sky,ou=people,dc=example,dc=org");
            System.out.println(server.getListenPort());
            new BufferedReader(new InputStreamReader(System.in)).readLine();
        } finally {
            server.shutDown(true);
        }
    }
}
