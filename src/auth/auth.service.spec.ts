import { Test, TestingModule } from '@nestjs/testing';
import { JwtService } from '@nestjs/jwt';
import { ConfigService } from '@nestjs/config';
import * as bcrypt from 'bcryptjs';
import * as fs from 'fs';
import { AuthService } from './auth.service';
import { PrismaService } from '../prisma/prisma.service';

jest.mock('fs');

describe('AuthService', () => {
  let service: AuthService;
  let prisma: {
    refreshToken: {
      findMany: jest.Mock;
      delete: jest.Mock;
      create: jest.Mock;
    };
    user: { findUnique: jest.Mock };
  };

  beforeEach(async () => {
    (fs.readFileSync as jest.Mock).mockReturnValue('fake-key');

    prisma = {
      refreshToken: {
        findMany: jest.fn(),
        delete: jest.fn(),
        create: jest.fn(),
      },
      user: { findUnique: jest.fn() },
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        AuthService,
        { provide: PrismaService, useValue: prisma },
        { provide: JwtService, useValue: { sign: jest.fn().mockReturnValue('signed.jwt.token') } },
        {
          provide: ConfigService,
          useValue: { get: jest.fn().mockReturnValue('keys/private.pem') },
        },
      ],
    }).compile();

    service = module.get<AuthService>(AuthService);
  });

  describe('logout', () => {
    it('deletes the matching refresh token and resolves (204 path)', async () => {
      const plainToken = 'my-refresh-token';
      const tokenHash = await bcrypt.hash(plainToken, 10);
      prisma.refreshToken.findMany.mockResolvedValue([
        { id: 'rt_1', tokenHash },
      ]);

      await service.logout('user_1', plainToken);

      expect(prisma.refreshToken.findMany).toHaveBeenCalledWith({
        where: { userId: 'user_1', revokedAt: null },
      });
      expect(prisma.refreshToken.delete).toHaveBeenCalledWith({
        where: { id: 'rt_1' },
      });
    });

    it('is idempotent and does not throw when no token matches', async () => {
      prisma.refreshToken.findMany.mockResolvedValue([]);

      await expect(service.logout('user_1', 'bogus-token')).resolves.toBeUndefined();
      expect(prisma.refreshToken.delete).not.toHaveBeenCalled();
    });

    it('does not delete a token belonging to a different comparison hash', async () => {
      const tokenHash = await bcrypt.hash('other-token', 10);
      prisma.refreshToken.findMany.mockResolvedValue([{ id: 'rt_2', tokenHash }]);

      await service.logout('user_1', 'wrong-token');

      expect(prisma.refreshToken.delete).not.toHaveBeenCalled();
    });
  });
});
