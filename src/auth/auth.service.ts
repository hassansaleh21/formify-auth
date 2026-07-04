import {
  Injectable,
  Logger,
  UnauthorizedException,
  ForbiddenException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import * as bcrypt from 'bcryptjs';
import * as fs from 'fs';
import { randomBytes } from 'crypto';
import { PrismaService } from '../prisma/prisma.service';
import { LoginDto } from './dto/login.dto';

const REFRESH_TOKEN_TTL_DAYS = 7;
const ACCESS_TOKEN_TTL = '15m';
const BCRYPT_ROUNDS = 10;

@Injectable()
export class AuthService {
  private readonly logger = new Logger(AuthService.name);
  private readonly privateKey: string;

  constructor(
    private readonly prisma: PrismaService,
    private readonly jwtService: JwtService,
    private readonly configService: ConfigService,
  ) {
    const privateKeyPath = this.configService.get<string>(
      'JWT_PRIVATE_KEY_PATH',
      'keys/private.pem',
    );
    this.privateKey = fs.readFileSync(privateKeyPath, 'utf8');
  }

  /**
   * A1-01: POST /api/v1/auth/login
   * 200 -> { accessToken, refreshToken }
   * 401 -> invalid credentials
   * 403 -> account disabled
   * 422 -> validation failure (handled by global ValidationPipe)
   */
  async login(dto: LoginDto) {
    const user = await this.prisma.user.findUnique({ where: { email: dto.email } });

    if (!user) {
      throw new UnauthorizedException('Invalid email or password');
    }

    const passwordMatches = await bcrypt.compare(dto.password, user.passwordHash);
    if (!passwordMatches) {
      throw new UnauthorizedException('Invalid email or password');
    }

    if (!user.isActive) {
      throw new ForbiddenException('Account is disabled');
    }

    const accessToken = this.jwtService.sign(
      { sub: user.id, email: user.email },
      { algorithm: 'RS256', privateKey: this.privateKey, expiresIn: ACCESS_TOKEN_TTL },
    );

    const refreshToken = this.generateOpaqueToken();
    const tokenHash = await bcrypt.hash(refreshToken, BCRYPT_ROUNDS);
    const expiresAt = new Date();
    expiresAt.setDate(expiresAt.getDate() + REFRESH_TOKEN_TTL_DAYS);

    await this.prisma.refreshToken.create({
      data: { userId: user.id, tokenHash, expiresAt },
    });

    return { accessToken, refreshToken };
  }

  /**
   * A1-03: POST /api/v1/auth/logout
   * Requires a valid access-token JWT (enforced by JwtAuthGuard on the route).
   * Revokes (deletes) the matching refresh token from the DB.
   * The access token itself stays valid until its natural 15-min expiry — it's stateless.
   * Always 204, regardless of whether a matching refresh token was found (idempotent).
   */
  async logout(userId: string, refreshToken: string): Promise<void> {
    const candidates = await this.prisma.refreshToken.findMany({
      where: { userId, revokedAt: null },
    });

    const match = await this.findMatchingToken(candidates, refreshToken);

    if (match) {
      await this.prisma.refreshToken.delete({ where: { id: match.id } });
    } else {
      this.logger.warn(`Logout: no matching refresh token found for user ${userId}`);
    }
  }

  private async findMatchingToken(
    records: { id: string; tokenHash: string }[],
    plainToken: string,
  ) {
    for (const record of records) {
      if (await bcrypt.compare(plainToken, record.tokenHash)) {
        return record;
      }
    }
    return null;
  }

  private generateOpaqueToken(): string {
    return randomBytes(48).toString('hex');
  }
}
