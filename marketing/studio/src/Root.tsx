import { Composition, Folder, Still } from "remotion";
import { ExplainerCard } from "./ExplainerCard";
import { OffrigRisoFilm } from "./hero/OffrigRisoFilm";
import { OffrigShader } from "./hero/OffrigShader";
import { OffrigClip } from "./OffrigClip";
import { OffrigDemo } from "./OffrigDemo";
import { PocGlslShader } from "./pocs/PocGlslShader";
import { PocRisoFilm } from "./pocs/PocRisoFilm";
import { V1LivingPlate } from "./variants/V1LivingPlate";
import { V2MacroTerminal } from "./variants/V2MacroTerminal";
import {
  V3AtomExit124,
  V3AtomHybrid,
  V3AtomProvider,
  V3AtomShims,
} from "./variants/V3ContentAtoms";

export const RemotionRoot: React.FC = () => {
  return (
    <>
      <Folder name="Hero">
        <Composition
          id="OffrigShader"
          component={OffrigShader}
          durationInFrames={840}
          fps={60}
          width={1920}
          height={1080}
        />
        <Composition
          id="OffrigRisoFilm"
          component={OffrigRisoFilm}
          durationInFrames={432}
          fps={24}
          width={1920}
          height={1080}
        />
      </Folder>
      <Folder name="Overdrive">
        <Composition
          id="V1LivingPlate"
          component={V1LivingPlate}
          durationInFrames={780}
          fps={30}
          width={1920}
          height={1080}
        />
        <Composition
          id="V2MacroTerminal"
          component={V2MacroTerminal}
          durationInFrames={780}
          fps={30}
          width={1920}
          height={1080}
        />
        <Composition
          id="V3AtomHybrid"
          component={V3AtomHybrid}
          durationInFrames={420}
          fps={30}
          width={1920}
          height={1080}
        />
        <Composition
          id="V3AtomExit124"
          component={V3AtomExit124}
          durationInFrames={420}
          fps={30}
          width={1920}
          height={1080}
        />
        <Composition
          id="V3AtomShims"
          component={V3AtomShims}
          durationInFrames={420}
          fps={30}
          width={1920}
          height={1080}
        />
        <Composition
          id="V3AtomProvider"
          component={V3AtomProvider}
          defaultProps={{ providerSlug: "instavm" }}
          durationInFrames={420}
          fps={30}
          width={1920}
          height={1080}
        />
      </Folder>
      <Folder name="Legacy">
        <Composition
          id="OffrigDemo"
          component={OffrigDemo}
          durationInFrames={840}
          fps={30}
          width={1920}
          height={1080}
        />
        <Composition
          id="OffrigClip"
          component={OffrigClip}
          durationInFrames={480}
          fps={30}
          width={1920}
          height={1080}
        />
      </Folder>
      <Folder name="PoCs">
        <Still
          id="PocGlslShader"
          component={PocGlslShader}
          width={1920}
          height={1080}
        />
        <Still
          id="PocRisoFilm"
          component={PocRisoFilm}
          width={1920}
          height={1080}
        />
      </Folder>
      <Folder name="Plates">
        <Still
          id="OffrigExplainerCard"
          component={ExplainerCard}
          width={1600}
          height={900}
        />
      </Folder>
    </>
  );
};
