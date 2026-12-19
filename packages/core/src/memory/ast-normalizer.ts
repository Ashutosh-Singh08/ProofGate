import ts from 'typescript';
import { sha256 } from '../util/hash';

/**
 * Canonical AST serialisation + structural hashing.
 *
 * Trivia (comments, whitespace, formatting) and source positions are stripped,
 * so reformatting a file never invalidates a decision, while a real structural
 * change (new call, new argument, changed operator) does.
 */
export function canonicalAst(node: ts.Node): string {
  const serialize = (current: ts.Node): string => {
    if (ts.isIdentifier(current)) return `Id(${current.text})`;
    if (ts.isPrivateIdentifier(current)) return `PrivId(${current.text})`;
    if (ts.isStringLiteralLike(current)) {
      return current.text.length <= 32 ? `Str(${current.text})` : `Str(len=${current.text.length})`;
    }
    if (ts.isNumericLiteral(current)) return `Num(${current.text})`;
    if (ts.isRegularExpressionLiteral(current)) return 'Regex';
    if (ts.isNoSubstitutionTemplateLiteral(current)) return 'Tpl0';
    if (ts.isTemplateExpression(current)) {
      const spans = current.templateSpans.map((span) => serialize(span.expression)).join(', ');
      return `Tpl([${spans}])`;
    }
    if (ts.isPropertyAccessExpression(current)) {
      return `Member(${serialize(current.expression)}, ${current.name.text})`;
    }
    if (ts.isElementAccessExpression(current)) {
      return `Index(${serialize(current.expression)}, ${serialize(current.argumentExpression)})`;
    }
    if (ts.isCallExpression(current)) {
      const args = current.arguments.map(serialize).join(', ');
      return `Call(${serialize(current.expression)}, [${args}])`;
    }
    if (ts.isNewExpression(current)) {
      const args = (current.arguments ?? []).map(serialize).join(', ');
      return `New(${serialize(current.expression)}, [${args}])`;
    }
    if (ts.isBinaryExpression(current)) {
      const operator = ts.SyntaxKind[current.operatorToken.kind];
      return `Bin(${operator}, ${serialize(current.left)}, ${serialize(current.right)})`;
    }
    if (ts.isPrefixUnaryExpression(current)) {
      return `Unary(${ts.SyntaxKind[current.operator]}, ${serialize(current.operand)})`;
    }
    if (ts.isPostfixUnaryExpression(current)) {
      return `Post(${ts.SyntaxKind[current.operator]}, ${serialize(current.operand)})`;
    }
    if (ts.isConditionalExpression(current)) {
      return `Cond(${serialize(current.condition)}, ${serialize(current.whenTrue)}, ${serialize(current.whenFalse)})`;
    }
    if (ts.isAwaitExpression(current)) return `Await(${serialize(current.expression)})`;
    if (ts.isParenthesizedExpression(current)) return serialize(current.expression);
    if (ts.isAsExpression(current) || ts.isTypeAssertionExpression(current)) {
      return serialize(current.expression);
    }
    if (ts.isNonNullExpression(current)) return serialize(current.expression);
    if (ts.isVariableDeclaration(current)) {
      return `Var(${serialize(current.name)}, ${current.initializer ? serialize(current.initializer) : 'none'})`;
    }
    if (ts.isParameter(current)) return `Param(${serialize(current.name)})`;
    if (ts.isBlock(current)) {
      return `Block([${current.statements.map(serialize).join(', ')}])`;
    }
    if (ts.isIfStatement(current)) {
      const elsePart = current.elseStatement ? serialize(current.elseStatement) : 'none';
      return `If(${serialize(current.expression)}, ${serialize(current.thenStatement)}, ${elsePart})`;
    }
    if (ts.isReturnStatement(current)) {
      return `Ret(${current.expression ? serialize(current.expression) : 'none'})`;
    }
    if (ts.isThrowStatement(current)) {
      return `Throw(${current.expression ? serialize(current.expression) : 'none'})`;
    }
    if (ts.isObjectLiteralExpression(current)) {
      const properties = current.properties.map(serialize).join(', ');
      return `Obj([${properties}])`;
    }
    if (ts.isPropertyAssignment(current)) {
      return `Prop(${serialize(current.name)}, ${serialize(current.initializer)})`;
    }
    if (ts.isShorthandPropertyAssignment(current)) return `Short(${current.name.text})`;
    if (ts.isArrayLiteralExpression(current)) {
      return `Arr([${current.elements.map(serialize).join(', ')}])`;
    }
    if (ts.isSpreadElement(current)) return `Spread(${serialize(current.expression)})`;
    if (ts.isArrowFunction(current) || ts.isFunctionExpression(current) || ts.isFunctionDeclaration(current)) {
      const params = current.parameters.map(serialize).join(', ');
      const body = current.body ? serialize(current.body) : 'none';
      return `Fn([${params}], ${body})`;
    }
    if (ts.isMethodDeclaration(current)) {
      const params = current.parameters.map(serialize).join(', ');
      const body = current.body ? serialize(current.body) : 'none';
      return `Method(${current.name.getText()}, [${params}], ${body})`;
    }

    const children: string[] = [];
    ts.forEachChild(current, (child) => {
      children.push(serialize(child));
    });
    return `${ts.SyntaxKind[current.kind]}(${children.join(', ')})`;
  };

  return serialize(node);
}

/** SHA-256 of the canonical AST of a subtree. */
export function hashAst(node: ts.Node): string {
  return sha256(canonicalAst(node));
}

/** Structural hash of a whole function. */
export function hashFunction(fn: ts.FunctionLikeDeclaration): string {
  return hashAst(fn);
}
