import jwt from 'jsonwebtoken';

const JWT_SECRET = process.env.JWT_SECRET || 'dev-fallback-secret';

export async function resetWorkspace(prisma: any) {
  await prisma.scanIssue.deleteMany();
}

export function issueToken(userId: string) {
  return jwt.sign({ userId }, JWT_SECRET);
}
