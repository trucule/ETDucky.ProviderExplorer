using System.Globalization;
using System.Text;
using ETDucky.ProviderExplorer.Models;

namespace ETDucky.ProviderExplorer.Services;

/// <summary>
/// Builds the text of the event details panel on the Sniffer tab: what the
/// selected event ID and opcode mean, and the decoded samples captured for
/// it. Kept apart from the form so it can be tested without a window.
/// </summary>
public static class SniffDetailFormatter
{
    public static string Format(SniffResult sniff, int eventId, string task, string opcode, long count)
    {
        var sb = new StringBuilder();
        AppendSummarySection(sb, sniff, eventId, task, opcode, count);

        // Opcode explanation: look up against the standard table first, fall
        // back to a "provider-defined" note for values outside 0-10.
        AppendOpcodeSection(sb, opcode);

        // Sample payloads: show the decoded events the sniffer kept. The
        // sampling cap is in ProviderSniffer; this code just renders whatever
        // arrived.
        AppendSamplesSection(sb, sniff.Samples, new EventBreakdownKey(eventId, task, opcode));
        return sb.ToString();
    }

    // The provider, event ID, task, opcode and count lines, then the
    // EVENT ID explanation.
    private static void AppendSummarySection(
        StringBuilder sb, SniffResult sniff, int eventId, string task, string opcode, long count)
    {
        sb.AppendLine(CultureInfo.InvariantCulture, $"Provider : {sniff.ProviderName}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"Event ID : {eventId}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"Task     : {(string.IsNullOrEmpty(task) ? "(none declared by the provider)" : task)}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"Opcode   : {(string.IsNullOrEmpty(opcode) ? "(none declared)" : opcode)}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"Count    : {count:N0} over {sniff.Duration.TotalSeconds:0.0}s ({(count / Math.Max(sniff.Duration.TotalSeconds, 0.001)):N1}/s)");
        sb.AppendLine();

        // Event ID explanation — generic but factual, since the meaning of an
        // event ID is provider-defined.
        sb.AppendLine("EVENT ID");
        sb.AppendLine(WordWrap(EtwReference.ExplainEventId(eventId, sniff.ProviderName), 80));
        sb.AppendLine();
    }

    // The OPCODE section.
    private static void AppendOpcodeSection(StringBuilder sb, string opcode)
    {
        sb.AppendLine("OPCODE");
        var opcodeNum = EtwReference.TryParseOpcodeValue(opcode);
        // TryParseOpcodeValue already resolves a standard opcode name to its
        // number, so the number alone decides which of the three texts shows.
        var opcodeEntry = opcodeNum.HasValue ? EtwReference.LookupOpcode(opcodeNum.Value) : null;

        if (opcodeEntry != null)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"{opcodeEntry.Name} — standard ETW opcode.");
            sb.AppendLine(WordWrap(opcodeEntry.Description, 80));
        }
        else if (opcodeNum.HasValue)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"Value {opcodeNum.Value} — provider-defined opcode.");
            sb.AppendLine("Standard ETW reserves values 0–10 for protocol opcodes (Info, Start, Stop, DCStart, DCStop, Extension, Reply, Resume, Suspend, Send, Receive). Values 11 and above are defined by the provider in its own manifest; the friendly name (when present) appears above next to 'Opcode'.");
        }
        else
        {
            sb.AppendLine("Opcode value not reported by the parser.");
        }
        sb.AppendLine();
    }

    // The SAMPLES section for one (event ID, task, opcode) key.
    private static void AppendSamplesSection(
        StringBuilder sb,
        IReadOnlyDictionary<EventBreakdownKey, IReadOnlyList<EventSample>> samples,
        EventBreakdownKey key)
    {
        sb.AppendLine("SAMPLES");
        if (samples.TryGetValue(key, out var keySamples) && keySamples.Count > 0)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"{keySamples.Count} decoded sample(s) of this event captured during the sniff:");
            sb.AppendLine();
            for (var i = 0; i < keySamples.Count; i++)
            {
                var s = keySamples[i];
                sb.AppendLine(CultureInfo.InvariantCulture, $"── Sample {i + 1} ──");
                sb.AppendLine(CultureInfo.InvariantCulture, $"timestamp : {s.TimestampUtc:yyyy-MM-dd HH:mm:ss.fff} UTC");
                sb.AppendLine(CultureInfo.InvariantCulture, $"process   : PID {s.ProcessId}, TID {s.ThreadId}");

                if (!string.IsNullOrWhiteSpace(s.FormattedMessage))
                {
                    sb.AppendLine();
                    sb.AppendLine("message:");
                    sb.AppendLine(WordWrap(s.FormattedMessage, 78, indent: "  "));
                }

                if (s.Payload.Count > 0)
                {
                    sb.AppendLine();
                    sb.AppendLine("payload fields:");
                    foreach (var field in s.Payload)
                        sb.AppendLine(CultureInfo.InvariantCulture, $"  {field.Name} = {field.Value}");
                }
                else
                {
                    sb.AppendLine();
                    sb.AppendLine("payload: (no fields decoded by TDH)");
                }
                sb.AppendLine();
            }
        }
        else
        {
            sb.AppendLine("No decoded samples available for this event.");
            sb.AppendLine();
            sb.AppendLine("Sampling is bounded — the sniffer keeps up to 3 decoded events per (Event ID, Opcode, Task) combination. High-volume events may have all their slots filled before this row's first event arrived in a continuous sniff; bounded sniffs fill samples in arrival order.");
        }
    }

    /// <summary>
    /// Simple word-wrap for the details and help panels. The TextBox does its own
    /// wrapping at the control boundary, but pre-wrapping at a fixed column
    /// keeps the educational paragraphs readable regardless of split width.
    /// </summary>
    public static string WordWrap(string text, int width, string indent = "")
    {
        if (string.IsNullOrEmpty(text)) return string.Empty;
        var words = text.Split(' ');
        var sb = new StringBuilder();
        var lineLen = 0;
        sb.Append(indent);
        foreach (var word in words)
        {
            if (lineLen > 0 && lineLen + word.Length + 1 > width)
            {
                sb.AppendLine();
                sb.Append(indent);
                lineLen = 0;
            }
            if (lineLen > 0) { sb.Append(' '); lineLen++; }
            sb.Append(word);
            lineLen += word.Length;
        }
        return sb.ToString();
    }
}
