using System.Text;
using ETDucky.ProviderExplorer.Services;
using Xunit;

namespace ETDucky.ProviderExplorer.Tests;

public class EtwReferenceTests
{
    [Theory]
    [InlineData(0, "Info")]
    [InlineData(1, "Start")]
    [InlineData(2, "Stop")]
    [InlineData(3, "DCStart")]
    [InlineData(4, "DCStop")]
    [InlineData(5, "Extension")]
    [InlineData(6, "Reply")]
    [InlineData(7, "Resume")]
    [InlineData(8, "Suspend")]
    [InlineData(9, "Send")]
    [InlineData(10, "Receive")]
    public void Standard_opcodes_resolve_by_number_and_by_name(int value, string name)
    {
        Assert.Equal(name, EtwReference.LookupOpcode(value)?.Name);
        Assert.Same(EtwReference.LookupOpcode(value), EtwReference.LookupOpcodeByName(name));
        Assert.Same(EtwReference.LookupOpcode(value), EtwReference.LookupOpcodeByName(name.ToUpperInvariant()));
        Assert.Equal(value, EtwReference.TryParseOpcodeValue(name));
        Assert.Equal(value, EtwReference.TryParseOpcodeValue(name.ToLowerInvariant()));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(11)]
    [InlineData(240)]
    public void Numbers_outside_the_standard_range_have_no_opcode_entry(int value)
        => Assert.Null(EtwReference.LookupOpcode(value));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("NotAnOpcode")]
    [InlineData("Star")]
    [InlineData(" Start")]
    public void Unknown_or_blank_names_have_no_opcode_entry(string? name)
    {
        Assert.Null(EtwReference.LookupOpcodeByName(name));
        Assert.Null(EtwReference.TryParseOpcodeValue(name));
    }

    [Theory]
    [InlineData("Opcode(20)", 20)]
    [InlineData("Opcode(2)", 2)]
    [InlineData("(7)", 7)]
    [InlineData("a(-3)b", -3)]
    [InlineData("Start(11)", 11)]
    [InlineData("a(5)x)", 5)]
    [InlineData("a(5)(x)", 5)]
    public void A_number_in_parentheses_is_the_opcode_value(string text, int value)
        => Assert.Equal(value, EtwReference.TryParseOpcodeValue(text));

    [Theory]
    [InlineData("Opcode()")]
    [InlineData("Opcode(x)")]
    [InlineData("Opcode(5")]
    [InlineData("Opcode5)")]
    [InlineData(")5(")]
    [InlineData("5")]
    public void Text_without_a_parenthesised_number_or_known_name_has_no_value(string text)
        => Assert.Null(EtwReference.TryParseOpcodeValue(text));

    [Theory]
    [InlineData(0, "LogAlways")]
    [InlineData(1, "Critical")]
    [InlineData(2, "Error")]
    [InlineData(3, "Warning")]
    [InlineData(4, "Informational")]
    [InlineData(5, "Verbose")]
    public void Standard_levels_resolve_by_number(int value, string name)
        => Assert.Equal(name, EtwReference.LookupLevel(value)?.Name);

    [Theory]
    [InlineData(-1)]
    [InlineData(6)]
    public void Numbers_outside_the_standard_range_have_no_level_entry(int value)
        => Assert.Null(EtwReference.LookupLevel(value));

    [Fact]
    public void Reference_tables_and_the_event_id_text_match_the_snapshot()
    {
        var sb = new StringBuilder();
        sb.Append("LEVELS\n");
        foreach (var (k, v) in EtwReference.EnumerateLevels()) sb.Append(k).Append(" | ").Append(v.Name).Append(" | ").Append(v.Description).Append('\n');
        sb.Append("OPCODES\n");
        foreach (var (k, v) in EtwReference.EnumerateOpcodes()) sb.Append(k).Append(" | ").Append(v.Name).Append(" | ").Append(v.Description).Append('\n');
        sb.Append("CHANNELS\n");
        foreach (var (k, v) in EtwReference.EnumerateChannels()) sb.Append(k).Append(" | ").Append(v.Name).Append(" | ").Append(v.Description).Append('\n');
        sb.Append("EVENT ID\n").Append(EtwReference.ExplainEventId(42, "Contoso-Provider")).Append('\n');
        Snapshot.Match("reference-tables", sb.ToString());
    }
}
