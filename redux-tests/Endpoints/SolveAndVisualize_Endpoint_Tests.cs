using System.Net;
using System.Text;
using System.Text.Json;
using Xunit;

namespace redux_tests;

#pragma warning disable CS1591

// Tests for /ProblemProvider/solveAndVisualize: one solver run, its answer and several visualizations' pictures.
// With a deterministic solver, the answer must match /solve and each picture must match /visualize?format=frames
// for the same solver, so the page sees exactly what the two separate requests gave it before.
public class SolveAndVisualize_Endpoint_Tests : IClassFixture<AppFactory> {
    private readonly HttpClient _client;

    public SolveAndVisualize_Endpoint_Tests(AppFactory factory) {
        _client = factory.CreateClient();
    }

    private const string Clique = "(({1,2,3,4,5,6},{{4,1},{1,2},{4,3},{3,2},{2,4},{5,2},{3,5},{5,4},{3,6},{6,4},{1,6}}),4)";
    private const string Rsa = "(55,3,13)";

    private async Task<(HttpStatusCode Status, JsonElement Body)> Post(string path, string instance) {
        var content = new StringContent(JsonSerializer.Serialize(instance), Encoding.UTF8, "application/json");
        var response = await _client.PostAsync(path, content, TestContext.Current.CancellationToken);
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        return (response.StatusCode, JsonDocument.Parse(body).RootElement.Clone());
    }

    [Fact]
    public async Task Answer_And_Picture_Match_Solve_And_Visualize_For_A_Deterministic_Solver() {
        var (status, body) = await Post("/ProblemProvider/solveAndVisualize?solver=cliquebruteforce&visualizations=cliquedefaultvisualization", Clique);
        Assert.Equal(HttpStatusCode.OK, status);

        var (_, solved) = await Post("/ProblemProvider/solve?solver=cliquebruteforce", Clique);
        Assert.Equal(solved.GetString(), body.GetProperty("solution").GetString());

        var (_, framed) = await Post("/ProblemProvider/visualize?visualization=cliquedefaultvisualization&solver=cliquebruteforce&format=frames", Clique);
        Assert.True(Visualize_Endpoint_Tests.JsonEquivalent(framed, body.GetProperty("visualizations").GetProperty("cliquedefaultvisualization")));
        Assert.Empty(body.GetProperty("refused").EnumerateObject());
    }

    // The RSA knowledge table takes any RSA solver; the Shor's pictures take only the Shor's solver, so with the
    // classical attack they are refused while the table and the answer still come back.
    [Fact]
    public async Task Visualizations_That_Cannot_Use_The_Solver_Are_Refused_Not_Fatal() {
        var (status, body) = await Post(
            "/ProblemProvider/solveAndVisualize?solver=rsafactoringattacksolver&visualizations=RSAKnowledgeTableVisualization,RSAShorsCircuitVisualization", Rsa);
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.False(string.IsNullOrEmpty(body.GetProperty("solution").GetString()));
        Assert.True(body.GetProperty("visualizations").TryGetProperty("RSAKnowledgeTableVisualization", out _));
        Assert.False(body.GetProperty("visualizations").TryGetProperty("RSAShorsCircuitVisualization", out _));
        Assert.Equal("solver_mismatch", body.GetProperty("refused").GetProperty("RSAShorsCircuitVisualization").GetString());
    }

    [Fact]
    public async Task No_Visualizations_Still_Gives_The_Answer() {
        var (status, body) = await Post("/ProblemProvider/solveAndVisualize?solver=cliquebruteforce", Clique);
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.False(string.IsNullOrEmpty(body.GetProperty("solution").GetString()));
        Assert.Empty(body.GetProperty("visualizations").EnumerateObject());
    }

    [Theory]
    [InlineData("solver=nosuchsolver&visualizations=cliquedefaultvisualization", "unknown_solver")]
    [InlineData("solver=cliquebruteforce&visualizations=nosuchvisualization", "unknown_visualization")]
    public async Task Unknown_Names_Are_Bad_Requests(string query, string error) {
        var (status, body) = await Post($"/ProblemProvider/solveAndVisualize?{query}", Clique);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(error, body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task An_Unreadable_Instance_Is_A_Parse_Error() {
        var (status, body) = await Post("/ProblemProvider/solveAndVisualize?solver=cliquebruteforce&visualizations=cliquedefaultvisualization", "not a graph");
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("instance_parse_error", body.GetProperty("error").GetString());
    }
}
