import { GoogleGenAI } from '@google/genai';

const ai = new GoogleGenAI({});

export async function handlePrompt(req: any, res: any) {
  const prompt = req.body?.prompt ?? '';
  const response = await ai.models.generateContent({
    model: 'gemini-2.5-flash',
    contents: prompt,
  });
  return res.json({ text: response.text });
}
