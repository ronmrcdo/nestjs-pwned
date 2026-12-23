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
> class-validator's `validateSync()` silently skips asynchronous rules, including this one, so breached passwords would be accepted. Use `validate()` instead. Nest's `ValidationPipe` is not affected.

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

Values that aren't strings are rejected without a lookup. Add `@IsOptional()` if the field can be left out.

## When Have I Been Pwned is unavailable

By default the password is **accepted** if the lookup fails, so an outage doesn't block signups. Use `onError` to log it:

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
