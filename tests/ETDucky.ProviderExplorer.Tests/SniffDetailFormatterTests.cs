using System.Text;
using ETDucky.ProviderExplorer.Models;
using ETDucky.ProviderExplorer.Services;
using Xunit;

namespace ETDucky.ProviderExplorer.Tests;

public class SniffDetailFormatterTests
{
    private static readonly DateTime T0 = new(2026, 1, 2, 3, 4, 5, 678, DateTimeKind.Utc);

    private static SniffResult Sniff(double seconds, params (EventBreakdownKey Key, EventSample[] Samples)[] samples)
        => new()
        {
            ProviderName = "Contoso-Provider",
            Duration = TimeSpan.FromSeconds(seconds),
            Samples = samples.ToDictionary(s => s.Key, s => (IReadOnlyList<EventSample>)s.Samples),
        };

    private static EventSample Sample(string message, params (string Name, string Value)[] fields)
        => new(T0, 1234, 5678, message, fields.Select(f => new EventPayloadField(f.Name, f.Value)).ToList());

    private static string Lines(string text) => text.Replace("\r\n", "\n", StringComparison.Ordinal);

    [Fact]
    public void Details_for_typical_rows_match_the_snapshot()
    {
        var key = new EventBreakdownKey(7, "ProcessStart", "Start");
        var longMessage = string.Join(' ', Enumerable.Repeat("wordy", 30));
        var sniff = Sniff(12.5, (key,
        [
            Sample("Process 4 started.", ("ImageName", "notepad.exe"), ("ParentId", "4")),
            Sample("   "),
            Sample(longMessage, ("Only", "one")),
        ]));

        var sb = new StringBuilder();
        void Case(string title, string text) => sb.Append("#### ").Append(title).Append('\n').Append(Lines(text)).Append("#### end\n");
        Case("standard opcode by name, three samples", SniffDetailFormatter.Format(sniff, 7, "ProcessStart", "Start", 1_234_567));
        Case("no task, no opcode, no samples", SniffDetailFormatter.Format(sniff, 8, "", "", 0));
        Case("provider-defined opcode", SniffDetailFormatter.Format(sniff, 9, "Task", "Opcode(20)", 3));
        Case("standard opcode by number", SniffDetailFormatter.Format(sniff, 9, "Task", "Opcode(3)", 3));
        Case("unparseable opcode", SniffDetailFormatter.Format(sniff, 9, "Task", "mystery", 3));
        Snapshot.Match("event-details", sb.ToString());
    }

    [Fact]
    public void Rate_uses_the_sniff_duration_with_a_one_millisecond_floor()
    {
        Assert.Contains("Count    : 10 over 4.0s (2.5/s)", SniffDetailFormatter.Format(Sniff(4), 1, "t", "o", 10), StringComparison.Ordinal);
        Assert.Contains("Count    : 3 over 0.0s (3,000.0/s)", SniffDetailFormatter.Format(Sniff(0), 1, "t", "o", 3), StringComparison.Ordinal);
        Assert.Contains("Count    : 3 over 0.0s (3,000.0/s)", SniffDetailFormatter.Format(Sniff(0.0005), 1, "t", "o", 3), StringComparison.Ordinal);
    }

    [Fact]
    public void Samples_are_shown_only_for_the_exact_event_task_and_opcode()
    {
        var sniff = Sniff(1, (new EventBreakdownKey(1, "t", "o"), [Sample("hit")]));
        const string none = "No decoded samples available for this event.";
        Assert.DoesNotContain(none, SniffDetailFormatter.Format(sniff, 1, "t", "o", 1), StringComparison.Ordinal);
        Assert.Contains(none, SniffDetailFormatter.Format(sniff, 2, "t", "o", 1), StringComparison.Ordinal);
        Assert.Contains(none, SniffDetailFormatter.Format(sniff, 1, "other", "o", 1), StringComparison.Ordinal);
        Assert.Contains(none, SniffDetailFormatter.Format(sniff, 1, "t", "other", 1), StringComparison.Ordinal);
    }

    [Fact]
    public void A_key_with_an_empty_sample_list_reads_as_no_samples()
    {
        var sniff = Sniff(1, (new EventBreakdownKey(1, "t", "o"), []));
        Assert.Contains("No decoded samples available for this event.", SniffDetailFormatter.Format(sniff, 1, "t", "o", 1), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("", 10, "", "")]
    [InlineData("one", 10, "", "one")]
    [InlineData("aaa bbb ccc", 7, "", "aaa bbb\nccc")]
    [InlineData("aaa bbb ccc", 6, "", "aaa\nbbb\nccc")]
    [InlineData("aaa bbb", 3, ">", ">aaa\n>bbb")]
    [InlineData("toolongword x", 4, "", "toolongword\nx")]
    [InlineData("a b", 3, "  ", "  a b")]
    [InlineData("a b", 2, "  ", "  a\n  b")]
    [InlineData("ab cd ef", 5, "", "ab cd\nef")]
    public void Word_wrap_breaks_between_words_at_the_width(string text, int width, string indent, string expected)
        => Assert.Equal(expected, Lines(SniffDetailFormatter.WordWrap(text, width, indent)));

    [Fact]
    public void Word_wrap_defaults_to_no_indent()
        => Assert.Equal("a\nb", Lines(SniffDetailFormatter.WordWrap("a b", 1)));

    [Theory]
    [InlineData(10, 4, 2.5)]
    [InlineData(10, 0, 0)]
    [InlineData(0, 5, 0)]
    public void Events_per_second_is_zero_without_a_duration(long events, double seconds, double expected)
        => Assert.Equal(expected, new SniffResult { TotalEvents = events, Duration = TimeSpan.FromSeconds(seconds) }.EventsPerSecond);

    [Fact]
    public void A_new_sniff_result_has_empty_collections_and_name()
    {
        var r = new SniffResult();
        Assert.Equal(string.Empty, r.ProviderName);
        Assert.Empty(r.Breakdown);
        Assert.Empty(r.Samples);
        Assert.Null(r.Error);
        var p = new ProviderInfo();
        Assert.Equal(string.Empty, p.Name);
        Assert.Empty(p.Keywords);
        Assert.Empty(p.Levels);
    }
}
