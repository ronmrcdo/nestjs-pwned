import { createHash } from 'node:crypto';
import { buildMessage, registerDecorator, type ValidationOptions } from 'class-validator';

export interface IsNotPwnedOptions {
  /** Milliseconds before the lookup counts as failed. Default 2000. */
  timeoutMs?: number;
  /** Called when the lookup fails. Return true to accept the password, false to reject it. Default accepts. */
  onError?: (error: unknown) => boolean;
}

/**
 * Rejects passwords found in Have I Been Pwned. Only the first 5 characters of the SHA-1 hash are sent.
 * `validateSync()` silently skips this check; use `validate()` or Nest's `ValidationPipe`.
 */
export function IsNotPwned(
  { timeoutMs = 2000, onError = () => true }: IsNotPwnedOptions = {},
  validationOptions?: ValidationOptions,
): PropertyDecorator {
  // An invalid timeout would fail every lookup, which onError accepts by default. Node timers cap at 2^31 - 1.
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 2 ** 31 - 1) {
    throw new RangeError(`IsNotPwned: timeoutMs must be an integer from 1 to 2147483647, got ${timeoutMs}`);
  }
  return (target, propertyKey) =>
    registerDecorator({
      name: 'isNotPwned',
      target: target.constructor,
      propertyName: propertyKey as string,
      options: validationOptions,
      async: true,
      validator: {
        async validate(value: unknown) {
          if (typeof value !== 'string') return false;
          try {
            return !(await isBreached(value, timeoutMs));
          } catch (error) {
            return onError(error);
          }
        },
        defaultMessage: buildMessage(
          (eachPrefix) => `${eachPrefix}$property must not have appeared in a known data breach`,
          validationOptions,
        ),
      },
    });
}

async function isBreached(password: string, timeoutMs: number): Promise<boolean> {
  const hash = createHash('sha1').update(password).digest('hex').toUpperCase();
  const response = await fetch(`https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`, {
    headers: { 'Add-Padding': 'true', 'User-Agent': 'nestjs-pwned' },
    signal: AbortSignal.timeout(timeoutMs),
  });
  // Read the body before checking the status: an unread body keeps the connection open.
  const body = await response.text();
  if (response.status !== 200) throw new Error(`HIBP responded with status ${response.status}`);
  // A proxy's HTML page must not be read as "not breached".
  if (!/^[0-9A-F]{35}:\d+/.test(body)) throw new Error('HIBP returned an unexpected response');
  // Padding rows have a count of 0, so only a non-zero count is a match.
  return new RegExp(`^${hash.slice(5)}:[1-9]`, 'm').test(body);
}
