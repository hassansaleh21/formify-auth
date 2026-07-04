import { Injectable } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';

// Rejects with 401 automatically if JWT is missing, malformed, expired, or has a bad signature.
@Injectable()
export class JwtAuthGuard extends AuthGuard('jwt') {}
