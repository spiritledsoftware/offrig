import { Audio } from "@remotion/media";
import { useEffect, useState } from "react";
import {
  AbsoluteFill,
  Sequence,
  staticFile,
  useDelayRender,
} from "remotion";
import { ensureFontsLoaded } from "./fonts";
import { SceneChaosHook } from "./scenes/SceneChaosHook";
import { SceneClosingSlam } from "./scenes/SceneClosingSlam";
import { SceneKineticRun } from "./scenes/SceneKineticRun";
import { SceneProviderFlash } from "./scenes/SceneProviderFlash";
import { SceneStrata3D } from "./scenes/SceneStrata3D";

export const OffrigClip: React.FC = () => {
  const { delayRender, continueRender, cancelRender } = useDelayRender();
  const [handle] = useState(() => delayRender("Loading OffrigClip fonts"));

  useEffect(() => {
    ensureFontsLoaded()
      .then(() => continueRender(handle))
      .catch((err) => cancelRender(err));
  }, [handle, continueRender, cancelRender]);

  return (
    <AbsoluteFill style={{ backgroundColor: "#111318" }}>
      <Audio src={staticFile("audio/offrig-clip-16s.wav")} volume={0.95} />

      <Sequence name="Chaos Hook" durationInFrames={120}>
        <SceneChaosHook />
      </Sequence>

      <Sequence name="Kinetic Run & Guard" from={120} durationInFrames={120}>
        <SceneKineticRun compact />
      </Sequence>

      <Sequence name="3D CoW Strata" from={240} durationInFrames={60}>
        <SceneStrata3D compact />
      </Sequence>

      <Sequence name="Provider Flash Reel" from={300} durationInFrames={60}>
        <SceneProviderFlash compact />
      </Sequence>

      <Sequence name="Closing Slam" from={360} durationInFrames={120}>
        <SceneClosingSlam />
      </Sequence>
    </AbsoluteFill>
  );
};
