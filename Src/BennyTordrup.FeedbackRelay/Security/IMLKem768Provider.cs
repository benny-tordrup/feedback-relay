namespace BennyTordrup.FeedbackRelay.Security;

public interface IMLKem768Provider : IDisposable
{
    byte[] ExportEncapsulationKey();
    byte[] ExportPrivateSeed();
    void Encapsulate(out byte[] ciphertext, out byte[] sharedSecret);
    byte[] Decapsulate(ReadOnlySpan<byte> ciphertext);
}
