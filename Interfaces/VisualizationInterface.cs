using API.Interfaces.JSON_Objects;
using API.Interfaces.JSON_Objects.Graphs;
using API.Tools;

namespace API.Interfaces;

interface IVisualization {
    string visualizationName { get; }
    string visualizationDefinition { get; }
    VisualizationType visualizationType { get; }
    string source { get; }
    // Repo-relative path of the file declaring this class; see SourceFile.
    string sourceFile { get; }
    string[] contributors { get; }
    ISolver solver { get; }
    API_JSON visualize(string problem);
    API_JSON SolvedVisualization(string problem, string solution);
    List<API_JSON> StepsVisualization(string problem, List<Object> steps);

    /// <summary>
    /// The answer shape (<c>TPartial</c> of <see cref="API.Interfaces.Steps.SolverStep{TPartial}"/>) this
    /// visualization draws steps for; null means it draws legacy untyped steps. Implement explicitly
    /// (<c>Type? IVisualization.StepShape =&gt; ...</c>) so it does not appear as a public member in /info.
    /// Ignored by JSON: an object written through an <see cref="IVisualization"/>-typed property (the reduce
    /// endpoint does this) would otherwise serialize this <see cref="Type"/>, which System.Text.Json rejects.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    Type? StepShape => null;

    /// <summary>
    /// The class names of the only solvers whose runs this visualization can draw, or null (the default) for any
    /// solver of its problem. Set it when the pictures need a record that only some solvers make: RSA's Shor's
    /// visualizations draw the quantum service's record, which only the RSA Shor's solver carries. /visualize then
    /// refuses any other solver it is asked for with solver_mismatch (leaving the solver out still uses
    /// <see cref="solver"/>, for the picture before a run). A visualization that sets it declares it as a public
    /// property, so it appears in /info and a frontend can grey out the solvers it cannot draw. Ignored by JSON
    /// here for the same reason as <see cref="StepShape"/>: visualizations that leave it out don't gain the field.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    string[]? compatibleSolvers => null;

    /// <summary>
    /// The first frame of a run: what /visualize shows before the solver's steps. By default the picture before any
    /// run (<see cref="visualize(string)"/>). A visualization whose before-run picture would be wrong once a run is
    /// known (one that says "run the solver to fill this in") draws a first frame from the same steps
    /// <see cref="StepsVisualization(string, List{object})"/> gets. With no steps it is always the before-run picture.
    /// </summary>
    API_JSON RunStartVisualization(string problem, List<Object> steps) => visualize(problem);
}

interface IVisualization<U> : IVisualization where U : IProblem {
    API_JSON IVisualization.visualize(string problem) {
        // Should there be some sort of contraint that assures there is a constructor
        // that matches the signature of a single `string` argument?
        // Perhaps a static `FromInstance(string instance)` method for `IProblem` will work.
        return visualize(ParseGuard.CreateProblem<U>(problem));
    }
    API_JSON visualize(U problem);

    API_JSON IVisualization.SolvedVisualization(string problem, string solution) {
        if (solution == "") return visualize(problem);
        // Should there be some sort of contraint that assures there is a constructor
        // that matches the signature of a single `string` argument?
        // Perhaps a static `FromInstance(string instance)` method for `IProblem` will work.
        return SolvedVisualization(ParseGuard.CreateProblem<U>(problem), solution);
    }
    API_JSON SolvedVisualization(U problem, string solution) {
        return new API_empty();
    }

    List<API_JSON> IVisualization.StepsVisualization(string problem, List<Object> steps) {
        if (steps.Count == 0)
            return new List<API_JSON>();
        return StepsVisualization(ParseGuard.CreateProblem<U>(problem), steps);
    }

    List<API_JSON> StepsVisualization(U problem, List<Object> steps) {
        return new List<API_JSON>();
    }

    API_JSON IVisualization.RunStartVisualization(string problem, List<Object> steps) {
        if (steps.Count == 0)
            return visualize(problem);
        return RunStartVisualization(ParseGuard.CreateProblem<U>(problem), steps);
    }

    API_JSON RunStartVisualization(U problem, List<Object> steps) {
        return visualize(problem);
    }
}

// Narrows visualize(U)'s return type from the bare API_JSON marker to the concrete payload
// shape a visualization actually produces, so callers can work with the real type instead of
// duck-typing on `kind` (see #524). Scoped to `visualize` only: SolvedVisualization and
// StepsVisualization keep returning API_JSON/List<API_JSON> at the IVisualization<U> level
// because their default bodies hand back API_empty()/an empty list regardless of TPayload,
// and IsEmptyVisualization() (AdditionalControllers/ProblemProvider.cs) depends on that
// API_empty sentinel — widening those to TPayload would break it for every class that leaves
// the defaults in place.
interface IVisualization<U, TPayload> : IVisualization<U> where U : IProblem where TPayload : API_JSON {
    new TPayload visualize(U problem);
    API_JSON IVisualization<U>.visualize(U problem) => visualize(problem);
}
