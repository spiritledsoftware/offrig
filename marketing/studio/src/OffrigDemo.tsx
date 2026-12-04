import { Audio } from "@remotion/media";
import { useEffect, useState } from "react";
import {
  AbsoluteFill,
  Sequence,
  staticFile,
  useDelayRender,
} from "remotion";
import { ensureFontsLoaded } from "./fonts";
import { SceneAgentsKinetic } from "./scenes/SceneAgentsKinetic";
import { SceneChaosHook } from "./scenes/SceneChaosHook";
import { SceneClosingSlam } from "./scenes/SceneClosingSlam";
import { SceneKineticRun } from "./scenes/SceneKineticRun";
import { SceneProviderFlash } from "./scenes/SceneProviderFlash";
import { SceneStrata3D } from "./scenes/SceneStrata3D";

export const OffrigDemo: React.FC = () => {
  const { delayRender, continueRender, cancelRender } = useDelayRender();
  const [handle] = useState(() => delayRender("Loading OffrigDemo fonts"));

  useEffect(() => {
    ensureFontsLoaded()
      .then(() => continueRender(handle))
      .catch((err) => cancelRender(err));
  }, [handle, continueRender, cancelRender]);

  return (
    <AbsoluteFill style={{ backgroundColor: "#111318" }}>
      <Audio src={staticFile("audio/offrig-demo-28s.wav")} volume={0.95} />

      <Sequence name="Chaos Hook" durationInFrames={120}>
        <SceneChaosHook />
      </Sequence>

      <Sequence name="Kinetic Run & Guard" from={120} durationInFrames={180}>
        <SceneKineticRun />
      </Sequence>

      <Sequence name="3D CoW Strata" from={300} durationInFrames={180}>
        <SceneStrata3D />
      </Sequence>

      <Sequence name="Provider Flash Reel" from={480} durationInFrames={120}>
        <SceneProviderFlash />
      </Sequence>

      <Sequence name="Shims & MCP" from={600} durationInFrames={120}>
        <SceneAgentsKinetic />
      </Sequence>

      <Sequence name="Closing Slam" from={720} durationInFrames={120}>
        <SceneClosingSlam />
      </Sequence>
    </AbsoluteFill>
  );
};
