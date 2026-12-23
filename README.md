# nestjs-pwned

A NestJS / class-validator decorator that rejects passwords found in [Have I Been Pwned](https://haveibeenpwned.com/Passwords). No API key and no runtime dependencies.

## Install

```sh
npm i nestjs-pwned class-validator class-transformer
```

Requires Node 18.16 or later.

## Usage

```ts
import { IsString } from 'class-validator';
import { IsNotPwned } from 'nestjs-pwned';

export class SignupDto {
  @IsString()
  @IsNotPwned()
  password: string;
}
```

There is no module to import. You only need Nest's usual `ValidationPipe`:

```ts
app.useGlobalPipes(new ValidationPipe());
```

A breached password gets Nest's standard validation response:

```json
{
  "statusCode": 400,
  "message": ["password must not have appeared in a known data breach"],
  "error": "Bad Request"
}
```

> [!WARNING]
> **Don't use `validateSync()` with this decorator.** The check needs a network request, and class-validator skips asynchronous rules in `validateSync()` without any error, so a breached password would pass. Use `await validate(dto)` instead. If you use Nest's `ValidationPipe`, you're already covered.

### Changing the status code

The `400` comes from Nest's `ValidationPipe`, not this package. To use another status, such as `422`, set it on the pipe:

```ts
app.useGlobalPipes(
  new ValidationPipe({ errorHttpStatusCode: HttpStatus.UNPROCESSABLE_ENTITY }),
);
```

This applies to every validation error the pipe handles, not only breached passwords. To control the response body too, use the pipe's `exceptionFactory` option.

## Options

```ts
@IsNotPwned(options?, validationOptions?)
```

| Option | Default | Description |
|---|---|---|
| `timeoutMs` | `2000` | Milliseconds before the lookup counts as failed. Must be a positive integer; anything else throws at startup |
| `onError` | `() => true` | Called when the lookup fails. Return `true` to accept the password or `false` to reject it |

The second argument takes class-validator's own options, such as `message`, `groups` and `each`:

```ts
@IsNotPwned({}, { message: 'This password was found in a data breach. Please choose another.' })
```

To share options between DTOs, wrap the decorator:

```ts
export const StrictPassword = () => IsNotPwned({ timeoutMs: 1000, onError: () => false });
```

With `each: true`, every array item sends its own request. `@ArrayMaxSize()` alone doesn't prevent this, because class-validator still runs the other rules after one fails. To stop oversized arrays before any request, put `@ArrayMaxSize()` **below** `@IsNotPwned()` and enable `stopAtFirstError`:

```ts
@IsNotPwned({}, { each: true })
@ArrayMaxSize(5)
passwords: string[];

// main.ts
app.useGlobalPipes(new ValidationPipe({ stopAtFirstError: true }));
```

Values that aren't strings are rejected without a lookup. Add `@IsOptional()` if the field can be left out.

## When Have I Been Pwned is unavailable

By default the password is **accepted** if the lookup fails, so an outage doesn't block signups. Nothing is logged, so if a firewall or required proxy blocks `api.pwnedpasswords.com`, the check stays off without any sign. In production, use `onError` to log failures:

```ts
const logger = new Logger('IsNotPwned');

@IsNotPwned({
  onError: (error) => {
    logger.warn(error);
    return true;
  },
})
```

If you return `false`, the user sees the same breach message even though the password wasn't checked.

## Privacy

Only the first 5 characters of the password's SHA-1 hash are sent, never the password or its full hash. Responses are padded so their size doesn't reveal which prefix was requested.

## Credit

Breach data comes from [Have I Been Pwned](https://haveibeenpwned.com/Passwords). This package is unofficial and not affiliated with it.

MIT licence.
