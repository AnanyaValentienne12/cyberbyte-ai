import { NextRequest, NextResponse } from "next/server";
import { extractUrlFeatures, InvalidUrlError } from "@/lib/urlFeatures";
import { runAiAnalysis } from "@/lib/aiAnalyst";

// Force this route to run on the Node.js runtime (not edge), since it makes
// an outbound API call with a server-only secret.
export const runtime = "nodejs";

export async function POST(req: NextRequest) {
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Malformed request body." }, { status: 400 });
  }

  const url = (body as { url?: unknown })?.url;
  if (typeof url !== "string" || !url.trim()) {
    return NextResponse.json({ error: "Please enter a URL to analyze." }, { status: 400 });
  }

  if (url.length > 2048) {
    return NextResponse.json({ error: "URL is too long to analyze." }, { status: 400 });
  }

  // --- Step 1: deterministic, code-only feature extraction ---
  let features;
  try {
    features = extractUrlFeatures(url);
  } catch (err) {
    if (err instanceof InvalidUrlError) {
      return NextResponse.json({ error: err.message }, { status: 400 });
    }
    return NextResponse.json({ error: "Couldn't parse this URL." }, { status: 400 });
  }

  // --- Step 2: AI reasoning over the evidence, with automatic fallback ---
  try {
    const result = await runAiAnalysis(features);
    return NextResponse.json({ result, features });
  } catch (err) {
    console.error("Unexpected analysis failure:", err);
    return NextResponse.json(
      { error: "Something went wrong analyzing this URL. Please try again." },
      { status: 500 }
    );
  }
}
