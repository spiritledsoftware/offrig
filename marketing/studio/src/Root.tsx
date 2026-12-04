import { Composition, Folder, Still } from "remotion";
import { ExplainerCard } from "./ExplainerCard";
import { OffrigClip } from "./OffrigClip";
import { OffrigDemo } from "./OffrigDemo";

export const RemotionRoot: React.FC = () => {
  return (
    <>
      <Folder name="Videos">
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
