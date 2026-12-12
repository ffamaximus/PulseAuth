using System.Collections.Concurrent;
using System.Linq.Expressions;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using Microsoft.EntityFrameworkCore;

namespace PulseAuth.EntityFramework.Internal;

/// <summary>
/// <c>ExecuteUpdateAsync</c> / <c>ExecuteDeleteAsync</c> that work with <b>any</b> EF Core version
/// from 8 to 10+, whatever version this assembly was compiled against.
/// </summary>
/// <remarks>
/// EF Core 10 moved both methods from <c>RelationalQueryableExtensions</c> (Relational package) to
/// <c>EntityFrameworkQueryableExtensions</c> (core package), and replaced the
/// <c>Expression&lt;Func&lt;SetPropertyCalls&lt;T&gt;, SetPropertyCalls&lt;T&gt;&gt;&gt;</c> setter argument
/// with <c>Action&lt;UpdateSettersBuilder&lt;T&gt;&gt;</c>. A direct call therefore binds to one major only:
/// a build compiled against EF Core 8/9 throws <see cref="MissingMethodException"/> on EF Core 10,
/// and one compiled against EF Core 10 cannot run on EF Core 8/9 (e.g. Pomelo MySQL 9 on .NET 10).
/// The method is resolved once per entity type at runtime and invoked with the argument shape that
/// version expects, so the generated SQL is exactly the same as a direct call.
/// </remarks>
internal static class EfBulk
{
    private const string UpdateName = "ExecuteUpdateAsync";
    private const string DeleteName = "ExecuteDeleteAsync";

    // EF Core 10+ first, then EF Core 7–9.
    private static readonly Type[] Hosts = new[]
    {
        typeof(EntityFrameworkQueryableExtensions),
        Type.GetType("Microsoft.EntityFrameworkCore.RelationalQueryableExtensions, Microsoft.EntityFrameworkCore.Relational", throwOnError: false),
    }.OfType<Type>().ToArray();

    private static readonly ConcurrentDictionary<Type, MethodInfo> DeleteMethods = new();
    private static readonly ConcurrentDictionary<Type, UpdateShape> UpdateMethods = new();

    /// <summary>Deletes every row matched by <paramref name="source"/> with a single DELETE statement.</summary>
    public static Task<int> ExecuteDeleteCompatAsync<T>(this IQueryable<T> source, CancellationToken ct = default)
    {
        var method = DeleteMethods.GetOrAdd(typeof(T), static t => FindDelete(t));
        return Invoke(method, source, ct);
    }

    /// <summary>
    /// Updates every row matched by <paramref name="source"/> with a single UPDATE statement.
    /// <paramref name="setters"/> declares the columns to set, e.g.
    /// <c>s =&gt; s.Set(t =&gt; t.IsConsumed, true)</c>.
    /// </summary>
    public static Task<int> ExecuteUpdateCompatAsync<T>(
        this IQueryable<T> source, Action<Setters<T>> setters, CancellationToken ct = default)
    {
        var list = new Setters<T>();
        setters(list);
        if (list.Items.Count == 0)
            throw new ArgumentException("At least one property must be set.", nameof(setters));

        var shape = UpdateMethods.GetOrAdd(typeof(T), static t => FindUpdate(t));
        object argument = shape.IsActionBuilder
            ? BuildAction(shape, list.Items)
            : BuildExpression(shape, list.Items);

        return Invoke(shape.Method, source, argument, ct);
    }

    /// <summary>The columns to set in an <see cref="ExecuteUpdateCompatAsync{T}"/> call.</summary>
    public sealed class Setters<T>
    {
        internal List<Setter> Items { get; } = new();

        /// <summary>Sets <paramref name="property"/> to a constant (sent as a SQL parameter).</summary>
        public Setters<T> Set<TProperty>(Expression<Func<T, TProperty>> property, TProperty value)
        {
            // Same shape as a captured local in a C# lambda (closure member access), so EF Core
            // parameterizes it instead of inlining a literal (one cached query plan for all values).
            var p = Expression.Parameter(typeof(T), "e");
            var box = new StrongBox<TProperty>(value);
            var valueLambda = Expression.Lambda<Func<T, TProperty>>(
                Expression.Field(Expression.Constant(box), nameof(StrongBox<TProperty>.Value)), p);
            return Set(property, valueLambda);
        }

        /// <summary>Sets <paramref name="property"/> to an expression evaluated by the database.</summary>
        public Setters<T> Set<TProperty>(Expression<Func<T, TProperty>> property, Expression<Func<T, TProperty>> value)
        {
            ArgumentNullException.ThrowIfNull(property);
            ArgumentNullException.ThrowIfNull(value);
            Items.Add(new Setter(typeof(TProperty), property, value));
            return this;
        }
    }

    internal sealed record Setter(Type PropertyType, LambdaExpression Property, LambdaExpression Value);

    /// <param name="Method">The closed <c>ExecuteUpdateAsync&lt;T&gt;</c>.</param>
    /// <param name="IsActionBuilder">EF Core 10+ (<c>Action&lt;UpdateSettersBuilder&lt;T&gt;&gt;</c>).</param>
    /// <param name="BuilderType"><c>UpdateSettersBuilder&lt;T&gt;</c> or <c>SetPropertyCalls&lt;T&gt;</c>.</param>
    /// <param name="SetProperty">Open <c>SetProperty&lt;TProperty&gt;(property, valueExpression)</c> overload.</param>
    private sealed record UpdateShape(MethodInfo Method, bool IsActionBuilder, Type BuilderType, MethodInfo SetProperty);

    // ---- EF Core 7–9: Expression<Func<SetPropertyCalls<T>, SetPropertyCalls<T>>> ----------------

    private static LambdaExpression BuildExpression(UpdateShape shape, IReadOnlyList<Setter> setters)
    {
        // s => s.SetProperty(p1, v1).SetProperty(p2, v2)... — the tree the C# compiler emits.
        var s = Expression.Parameter(shape.BuilderType, "s");
        Expression body = s;
        foreach (var setter in setters)
            body = Expression.Call(body, shape.SetProperty.MakeGenericMethod(setter.PropertyType), setter.Property, setter.Value);

        var funcType = typeof(Func<,>).MakeGenericType(shape.BuilderType, shape.BuilderType);
        return Expression.Lambda(funcType, body, s);
    }

    // ---- EF Core 10+: Action<UpdateSettersBuilder<T>> ---------------------------------------------

    private static Delegate BuildAction(UpdateShape shape, IReadOnlyList<Setter> setters)
    {
        var applier = new ActionApplier(shape.SetProperty, setters);
        var apply = typeof(ActionApplier).GetMethod(nameof(ActionApplier.Apply))!.MakeGenericMethod(shape.BuilderType);
        return Delegate.CreateDelegate(typeof(Action<>).MakeGenericType(shape.BuilderType), applier, apply);
    }

    private sealed class ActionApplier(MethodInfo setProperty, IReadOnlyList<Setter> setters)
    {
        public void Apply<TBuilder>(TBuilder builder)
        {
            foreach (var setter in setters)
            {
                try
                {
                    setProperty.MakeGenericMethod(setter.PropertyType)
                               .Invoke(builder, new object[] { setter.Property, setter.Value });
                }
                catch (TargetInvocationException ex) when (ex.InnerException is not null)
                {
                    ExceptionDispatchInfo.Capture(ex.InnerException).Throw();
                }
            }
        }
    }

    // ---- Resolution ---------------------------------------------------------------------------------

    private static MethodInfo FindDelete(Type entityType)
    {
        foreach (var host in Hosts)
        {
            var method = host.GetMethods(BindingFlags.Public | BindingFlags.Static).FirstOrDefault(m =>
                m.Name == DeleteName && m.IsGenericMethodDefinition && m.GetGenericArguments().Length == 1 &&
                m.GetParameters() is { Length: 2 } p &&
                IsQueryableOfFirstGenericArg(p[0].ParameterType, m) &&
                p[1].ParameterType == typeof(CancellationToken));

            if (method is not null)
                return method.MakeGenericMethod(entityType);
        }

        throw NotSupported(DeleteName);
    }

    private static UpdateShape FindUpdate(Type entityType)
    {
        foreach (var host in Hosts)
        {
            var candidates = host.GetMethods(BindingFlags.Public | BindingFlags.Static).Where(m =>
                m.Name == UpdateName && m.IsGenericMethodDefinition && m.GetGenericArguments().Length == 1 &&
                m.GetParameters() is { Length: 3 } p &&
                IsQueryableOfFirstGenericArg(p[0].ParameterType, m) &&
                p[2].ParameterType == typeof(CancellationToken));

            foreach (var open in candidates)
            {
                var method = open.MakeGenericMethod(entityType);
                var setterArg = method.GetParameters()[1].ParameterType;

                // EF Core 10+: Action<UpdateSettersBuilder<T>>
                if (setterArg.IsGenericType && setterArg.GetGenericTypeDefinition() == typeof(Action<>))
                {
                    var builder = setterArg.GetGenericArguments()[0];
                    if (FindSetProperty(builder) is { } sp)
                        return new UpdateShape(method, IsActionBuilder: true, builder, sp);
                }

                // EF Core 7–9: Expression<Func<SetPropertyCalls<T>, SetPropertyCalls<T>>>
                if (setterArg.IsGenericType && setterArg.GetGenericTypeDefinition() == typeof(Expression<>) &&
                    setterArg.GetGenericArguments()[0] is { IsGenericType: true } func &&
                    func.GetGenericTypeDefinition() == typeof(Func<,>))
                {
                    var builder = func.GetGenericArguments()[0];
                    if (FindSetProperty(builder) is { } sp)
                        return new UpdateShape(method, IsActionBuilder: false, builder, sp);
                }
            }
        }

        throw NotSupported(UpdateName);
    }

    /// <summary>
    /// The <c>SetProperty&lt;TProperty&gt;(property, valueExpression)</c> overload: both parameters have
    /// the same type (<c>Func&lt;T, TProperty&gt;</c> in EF Core 7–9,
    /// <c>Expression&lt;Func&lt;T, TProperty&gt;&gt;</c> in EF Core 10+), unlike the constant-value overload.
    /// </summary>
    private static MethodInfo? FindSetProperty(Type builderType)
        => builderType.GetMethods(BindingFlags.Public | BindingFlags.Instance).FirstOrDefault(m =>
            m.Name == "SetProperty" && m.IsGenericMethodDefinition && m.GetGenericArguments().Length == 1 &&
            m.GetParameters() is { Length: 2 } p && p[0].ParameterType == p[1].ParameterType);

    private static bool IsQueryableOfFirstGenericArg(Type parameterType, MethodInfo method)
        => parameterType.IsGenericType &&
           parameterType.GetGenericTypeDefinition() == typeof(IQueryable<>) &&
           parameterType.GetGenericArguments()[0] == method.GetGenericArguments()[0];

    private static Task<int> Invoke(MethodInfo method, params object[] args)
    {
        try
        {
            return (Task<int>)method.Invoke(null, args)!;
        }
        catch (TargetInvocationException ex) when (ex.InnerException is not null)
        {
            ExceptionDispatchInfo.Capture(ex.InnerException).Throw();
            throw; // unreachable
        }
    }

    private static NotSupportedException NotSupported(string name) => new(
        $"PulseAuth.EntityFramework could not find EF Core's '{name}' method. " +
        "Supported EF Core versions are 8.0 and later; make sure your EF Core provider references a matching " +
        "Microsoft.EntityFrameworkCore.Relational package.");
}
