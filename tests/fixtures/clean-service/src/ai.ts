import { GoogleGenAI } from '@google/genai';

const ai = new GoogleGenAI({});

export function rateLimitMiddleware(req: any, res: any, next: () => void) {
  next();
}

export async function generateSummary(prompt: string) {
  return ai.models.generateContent({
    model: 'gemini-2.5-flash',
    contents: prompt,
    config: {
      maxOutputTokens: 1024,
    },
  });
}
