// Cross-check of an Evidence Record with Bouncy Castle Java only (docs/cross-checks.md, Section 11).
// Uses no code of this project. Not run in CI; needs no network. Run through
// `cargo xtask cross-check bc-java <fixture>`, which checks the jars.
//
// Usage: java -cp <bcprov:bcpkix:bcutil> CrossCheckBc.java <record.der> <document> <time, epoch seconds>
// Prints the imprint (getPrimaryRootHash: messageImprint.hashedMessage of the first ArchiveTimeStamp)
// and the root Bouncy Castle recovers from the document (without reducedHashtree: its hash) or from
// reducedHashtree (BinaryTreeRootCalculator.recoverRootHash, the calculator of validatePresent).
// Checks with the ERS API of bcpkix (org.bouncycastle.tsp.ers):
//   ers:   the document is covered by the record at the given time (validatePresent: hash in the first
//          list, root recovered from reducedHashtree equals messageImprint, genTime not after the time);
//   token: the time-stamp token against its signing certificate (TimeStampToken.validate: signature,
//          ESS certificate binding, timeStamping extended key usage, validity at genTime).
// No certification path, no revocation. Prints one line per check. Exit status: 0 if every check
// passed, 1 if a check failed, 2 on a usage or input error.

import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.Security;
import java.util.Date;

import org.bouncycastle.asn1.tsp.ArchiveTimeStamp;
import org.bouncycastle.asn1.tsp.PartialHashtree;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.ers.BinaryTreeRootCalculator;
import org.bouncycastle.tsp.ers.ERSByteData;
import org.bouncycastle.tsp.ers.ERSEvidenceRecord;
import org.bouncycastle.util.encoders.Hex;

public class CrossCheckBc {
    public static void main(String[] args) throws Exception {
        if (args.length != 3) {
            System.err.println("usage: CrossCheckBc <record.der> <document> <time, epoch seconds>");
            System.exit(2);
        }
        Security.addProvider(new BouncyCastleProvider());
        byte[] record = Files.readAllBytes(Paths.get(args[0]));
        byte[] document = Files.readAllBytes(Paths.get(args[1]));
        Date at = new Date(Long.parseLong(args[2]) * 1000L);
        DigestCalculatorProvider digests = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();

        ERSEvidenceRecord evidenceRecord;
        try {
            evidenceRecord = new ERSEvidenceRecord(record, digests);
        } catch (Exception e) {
            System.out.println("decode: FAILED " + e);
            System.exit(1);
            return;
        }
        System.out.println("decode: OK");
        System.out.println("imprint: " + Hex.toHexString(evidenceRecord.getPrimaryRootHash()));
        ArchiveTimeStamp first = evidenceRecord.toASN1Structure().getArchiveTimeStampSequence()
            .getArchiveTimeStampChains()[0].getArchiveTimestamps()[0];
        DigestCalculator digest = digests.get(first.getDigestAlgorithmIdentifier());
        PartialHashtree[] tree = first.getReducedHashTree();
        byte[] recovered;
        if (tree == null || tree.length == 0) {
            digest.getOutputStream().write(document);
            digest.getOutputStream().close();
            recovered = digest.getDigest();
        } else {
            recovered = new BinaryTreeRootCalculator().recoverRootHash(digest, tree);
        }
        System.out.println("recovered root: " + Hex.toHexString(recovered));

        boolean passed = true;
        try {
            evidenceRecord.validatePresent(new ERSByteData(document), at);
            System.out.println("ers: OK");
        } catch (Exception e) {
            System.out.println("ers: FAILED " + e);
            passed = false;
        }

        X509CertificateHolder signer = evidenceRecord.getSigningCertificate();
        if (signer == null) {
            System.out.println("token: FAILED no signing certificate in the token");
            passed = false;
        } else {
            byte[] fingerprint = MessageDigest.getInstance("SHA-256").digest(signer.getEncoded());
            System.out.println("signer: " + signer.getSubject() + ", sha256 " + Hex.toHexString(fingerprint));
            try {
                evidenceRecord.validate(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(signer));
                System.out.println("token: OK");
            } catch (Exception e) {
                System.out.println("token: FAILED " + e);
                passed = false;
            }
        }
        System.exit(passed ? 0 : 1);
    }
}
