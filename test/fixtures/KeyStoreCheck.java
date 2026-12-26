import java.security.KeyStore;
import java.security.Provider;
import java.security.Signature;
import java.nio.charset.StandardCharsets;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;

public class KeyStoreCheck {
    public static void main(String[] args) throws Exception {
        String format = args[0], client = args[1], realm = args[2];
        KeyStore archive;
        if (format.equals("BCFKS")) {
            Provider provider = (Provider) Class.forName("org.bouncycastle.jce.provider.BouncyCastleProvider")
                    .getConstructor().newInstance();
            archive = KeyStore.getInstance(format, provider);
        } else {
            archive = KeyStore.getInstance(format);
        }
        archive.load(System.in, System.getenv("TEST_STORE_PASSWORD").toCharArray());
        boolean generated = System.getenv("TEST_KEY_PASSWORD") != null;
        if (archive.size() != (realm.isEmpty() ? 1 : 2) || archive.isKeyEntry(client) != generated)
            throw new AssertionError("Unexpected archive entries");
        var cert = archive.getCertificate(client);
        String proof = null;
        if (generated) {
            var key = (RSAPrivateKey) archive.getKey(client, System.getenv("TEST_KEY_PASSWORD").toCharArray());
            var pub = (RSAPublicKey) cert.getPublicKey();
            if (!pub.getModulus().equals(key.getModulus())) throw new AssertionError("Key mismatch");
            var signer = Signature.getInstance("SHA256withRSA");
            signer.initSign(key);
            signer.update(args[3].getBytes(StandardCharsets.US_ASCII));
            proof = Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign());
        } else if (!archive.isCertificateEntry(client)) {
            throw new AssertionError("Expected a public certificate");
        }
        System.out.println(Base64.getEncoder().encodeToString(cert.getEncoded()));
        if (!realm.isEmpty()) {
            if (!archive.isCertificateEntry(realm)) throw new AssertionError("Expected a realm certificate");
            System.out.println(Base64.getEncoder().encodeToString(archive.getCertificate(realm).getEncoded()));
        }
        if (proof != null) System.out.println(proof);
    }
}
