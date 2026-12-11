using System.Numerics;
using API.Interfaces;
using API.Problems.NPComplete.NPC_RSA.Solvers;
using API.Problems.NPComplete.NPC_RSA.Verifiers;
using API.Problems.NPComplete.NPC_RSA.Visualizations;

namespace API.Problems.NPComplete.NPC_RSA;

/// <summary>
/// The RSA problem from an eavesdropper's point of view: given a public key (N, e) and intercepted
/// ciphertext, recover the plaintext.
///
/// The instance always gives the sender's plaintext (the message), never the ciphertext, so a student
/// writes the message they want sent and watches it be encrypted and attacked. Two forms:
/// <list type="bullet">
/// <item><c>(N,e,m)</c>: one message number m with 0 &lt;= m &lt; N. It is encrypted to c = m^e mod N. The
/// answer is the recovered m.</item>
/// <item><c>(N,e,"TEXT")</c>: a message of letters and spaces, encrypted letter by letter (see
/// <see cref="RSAAlphabet"/>). The answer is the recovered text.</item>
/// </list>
/// Either way the message is encrypted when the instance is read and only the ciphertexts are kept, so the
/// attacker, and every solver, sees exactly what an eavesdropper would.
///
/// The intended receiver decrypts with the private exponent d. An attacker has only the public values, so
/// every solver here is an attack. Checking a proposed answer is just encryption, which places the problem in NP.
/// </summary>
class RSA : IProblem<RSAFactoringAttackSolver, RSAVerifier, RSAKnowledgeTableVisualization> {

    // --- Fields ---
    public string problemName { get; } = "RSA";
    public string problemLink { get; } = "https://en.wikipedia.org/wiki/RSA_problem";
    public string formalDefinition { get; } = "RSA = {<N, e, c> | some m with 0 <= m < N has m^e = c (mod N)}";
    public string problemDefinition { get; } =
        "Recover an RSA-encrypted message using only what an eavesdropper sees: the public key (N, e) " +
        "and the intercepted ciphertext. The intended receiver decrypts with the private exponent d; " +
        "an attacker has to find the message some other way, for example by factoring N to rebuild d.";
    public string inputDescription { get; } =
        "N, the public modulus (a product of two primes p and q); e, the public exponent; and the message to " +
        "send: either one number m below N, or letters and spaces in quotes, encrypted letter by letter " +
        "(A = 1 ... Z = 26, space = 27). The message is encrypted with (N, e); the attacker sees only the ciphertext";
    public string outputDescription { get; } =
        "The recovered message: the number m (with m^e = c (mod N)), or the message text";
    public string source { get; } =
        "Rivest, R. L., Shamir, A., and Adleman, L. (1978). A Method for Obtaining Digital Signatures and " +
        "Public-Key Cryptosystems. Communications of the ACM, 21(2), 120-126.";
    public string sourceLink { get; } = "https://doi.org/10.1145/359340.359342";
    // The walkthrough on georgelake.dev, opened on its high-school version (a switch on the page shows the CS one).
    public string walkthroughLink { get; } = "https://georgelake.dev/research/guides/rsa/#hs";
    public string sourceFile { get; } = SourceFile.Path();
    public string wikiName { get; } = "https://en.wikipedia.org/wiki/RSA_(cryptosystem)";
    public string[] contributors { get; } = { "George Lake" };

    public const string InstanceGrammar = "(N,e,m) or (N,e,\"TEXT\")";

    // A message, so a student sees message mode straight away. The Encryption Lesson's worked example is
    // the number form (55,3,13): the message 13 encrypts to the ciphertext 52.
    private static readonly string _defaultInstance = "(55,3,\"Hello World\")";
    public string defaultInstance { get; } = _defaultInstance;
    public string instanceFormat { get; } =
        $"Format: {InstanceGrammar}: public modulus N = p × q with two different primes, public exponent e with 1 < e < N sharing " +
        $"no factor with (p − 1)(q − 1), and the message " +
        $"to encrypt: one number m with 0 <= m < N, or letters and spaces in double quotes, which needs " +
        $"N > {RSAAlphabet.LargestCode}. Examples: (15,3,7) and {_defaultInstance}";
    public string certificateFormat { get; } =
        $"Format: {RSAVerifier.CertificateGrammar} Example: {RSAVerifier.CertificateExample}";
    public string instance { get; set; } = string.Empty;

    // Declared, not derived. Recovering m is easy to check (one encryption) and is not known to be
    // NP-complete or in P, the same standing as integer factorization (PRIMEFACTOR).
    public ComplexityClass complexityClass { get; } = ComplexityClass.NP;
    // Declared, not derived. Redux has no cryptography category yet; RSA is modular arithmetic.
    public ProblemType problemType { get; } = ProblemType.AlgebraAndNumberTheory;

    public RSAFactoringAttackSolver defaultSolver { get; } = new RSAFactoringAttackSolver();
    public RSAVerifier defaultVerifier { get; } = new RSAVerifier();
    public RSAKnowledgeTableVisualization defaultVisualization { get; } = new RSAKnowledgeTableVisualization();

    // --- Properties ---

    /// <summary>The public modulus N.</summary>
    public BigInteger modulus { get; }

    /// <summary>The public exponent e.</summary>
    public BigInteger publicExponent { get; }

    /// <summary>
    /// What the attacker intercepted: the encrypted message, one number in the (N,e,m) form or one per letter in
    /// text form. The message itself is never stored.
    /// </summary>
    public IReadOnlyList<BigInteger> ciphertexts { get; }

    /// <summary>True for an (N,e,"TEXT") instance, whose answer is text rather than a number.</summary>
    public bool isMessage { get; }

    // --- Constructors ---

    public RSA() : this(_defaultInstance) {
    }

    /// <summary>
    /// Reads "(N,e,m)" or "(N,e,"TEXT")" and encrypts the message. Only the format and the ranges are checked here: whether N really
    /// is a product of two distinct primes is something an attacker finds out, so the solvers report it.
    /// Parsed by hand because the instance parser (SPADE) has no quoted-text type.
    /// </summary>
    public RSA(string instance) {
        this.instance = instance;

        string body = instance.Trim();
        if (body.Length < 2 || body[0] != '(' || body[^1] != ')')
            throw Invalid("expected (N,e,m) or (N,e,\"TEXT\") in parentheses");
        // At most three parts, so any comma inside a message lands in the third one (and is then rejected).
        string[] parts = body[1..^1].Split(',', 3);
        if (parts.Length != 3)
            throw Invalid("expected three values: N, e, and the message (a number or quoted text)");

        modulus = ParseInteger(parts[0].Trim(), "N");
        publicExponent = ParseInteger(parts[1].Trim(), "e");
        if (modulus < 3)
            throw Invalid($"N must be at least 3, got {modulus}");
        if (publicExponent <= 1 || publicExponent >= modulus)
            throw Invalid($"e must satisfy 1 < e < N, got e = {publicExponent}");
        CheckKey();

        string third = parts[2].Trim();
        if (third.StartsWith('"')) {
            isMessage = true;
            ciphertexts = EncryptMessage(third);
        } else {
            BigInteger message = ParseInteger(third, "m");
            if (message < 0 || message >= modulus)
                throw Invalid($"the message m must satisfy 0 <= m < N so it survives encryption mod N, got m = {message}");
            ciphertexts = new[] { BigInteger.ModPow(message, publicExponent, modulus) };
        }
    }

    // --- Methods ---

    /// <summary>
    /// The answer for a full set of recovered plaintexts, one per ciphertext: the number itself, or in
    /// message mode the decoded text ("?" for a code that is not a letter, which a valid key never produces).
    /// </summary>
    public string Answer(IReadOnlyList<BigInteger> plaintexts) =>
        isMessage
            ? new string(plaintexts.Select(m => RSAAlphabet.Decode(m) ?? '?').ToArray())
            : plaintexts[0].ToString();

    /// <summary>Encrypts a quoted message letter by letter, as the sender would.</summary>
    private List<BigInteger> EncryptMessage(string quoted) {
        if (quoted.Length < 2 || !quoted.EndsWith('"'))
            throw Invalid("the message must be enclosed in double quotes");
        string message = quoted[1..^1];
        if (message.Length == 0)
            throw Invalid("the message is empty");
        foreach (char ch in message) {
            if (!RSAAlphabet.IsEncodable(ch))
                throw Invalid($"'{ch}' cannot be encrypted: a message may contain only letters A-Z and spaces");
        }
        if (modulus <= RSAAlphabet.LargestCode)
            throw Invalid($"a message needs N > {RSAAlphabet.LargestCode} so every letter code is below N, got N = {modulus}");

        return message.Select(ch => BigInteger.ModPow(RSAAlphabet.Encode(ch), publicExponent, modulus)).ToList();
    }

    private BigInteger ParseInteger(string text, string name) {
        if (!BigInteger.TryParse(text, out BigInteger value))
            throw Invalid($"{name} must be a whole number, got '{text}'");
        return value;
    }

    private ProblemParseException Invalid(string reason) => new(problemName, instance, reason);

    /// <summary>Keys up to this size are checked by factoring N when the instance is read (trial
    /// division to 10^6 is instant); bigger N, such as published test keys, are taken as given.</summary>
    private static readonly BigInteger CheckedKeyLimit = BigInteger.Pow(10, 12);

    /// <summary>
    /// Rejects a key that can't work, so a student hears why before any solver runs: N must be the product of
    /// two different primes, and e must share no factor with φ = (p − 1)(q − 1), or no private key d exists.
    /// </summary>
    private void CheckKey() {
        if (modulus > CheckedKeyLimit)
            return;
        List<BigInteger> factors = PrimeFactors(modulus);
        if (factors.Count != 2 || factors[0] == factors[1]) {
            string how = factors.Count == 1
                ? $"N = {modulus} is prime"
                : $"N = {modulus} = {string.Join(" × ", factors)}";
            throw Invalid($"RSA needs N = p × q with two different primes, but {how}. Try 15, 33, 55 or 77");
        }
        BigInteger p = factors[0], q = factors[1], phi = (p - 1) * (q - 1);
        if (BigInteger.GreatestCommonDivisor(publicExponent, phi) != 1) {
            BigInteger suggestion = 3;
            while (suggestion < modulus && BigInteger.GreatestCommonDivisor(suggestion, phi) != 1)
                suggestion += 2;
            throw Invalid($"e = {publicExponent} shares a factor with φ = ({p} − 1)({q} − 1) = {phi}, so no private key d exists. " +
                $"Pick an e that shares no factor with {phi}, for example e = {suggestion}");
        }
    }

    /// <summary>The prime factors of a small n, smallest first, with repeats.</summary>
    private static List<BigInteger> PrimeFactors(BigInteger n) {
        var factors = new List<BigInteger>();
        for (BigInteger d = 2; d * d <= n; d += d == 2 ? 1 : 2) {
            while (n % d == 0) {
                factors.Add(d);
                n /= d;
            }
        }
        if (n > 1)
            factors.Add(n);
        return factors;
    }
}
