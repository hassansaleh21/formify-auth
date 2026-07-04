import { Injectable } from '@nestjs/common';
import { PassportStrategy } from '@nestjs/passport';
import { ExtractJwt, Strategy } from 'passport-jwt';
import { ConfigService } from '@nestjs/config';
import * as fs from 'fs';
import { JwtPayload } from '../interfaces/jwt-payload.interface';

@Injectable()
export class JwtStrategy extends PassportStrategy(Strategy) {
  constructor(configService: ConfigService) {
    const publicKeyPath = configService.get<string>(
      'JWT_PUBLIC_KEY_PATH',
      'keys/public.pem',
    );

    super({
      jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
      ignoreExpiration: false,
      secretOrKey: fs.readFileSync(publicKeyPath, 'utf8'),
      algorithms: ['RS256'],
    });
  }

  // Whatever is returned here becomes `request.user` (accessed via @CurrentUser())
  async validate(payload: JwtPayload): Promise<JwtPayload> {
    return payload;
  }
}
