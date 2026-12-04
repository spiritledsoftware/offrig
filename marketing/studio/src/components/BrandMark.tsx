import type { CSSProperties } from "react";

type BrandMarkProps = {
  readonly size?: number;
  readonly theme?: "light" | "dark" | "cobalt";
  readonly style?: CSSProperties;
};

export const BrandMark: React.FC<BrandMarkProps> = ({
  size = 44,
  theme = "light",
  style,
}) => {
  const baseFill =
    theme === "cobalt"
      ? "#f8f9fc"
      : theme === "dark"
        ? "#4D7CFF"
        : "#1B4DFF";
  const overprintFill =
    theme === "cobalt"
      ? "#141B52"
      : theme === "dark"
        ? "#17245E"
        : "#141B52";
  const sandboxFill = theme === "dark" ? "#FF5E47" : "#FF4F38";

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      style={style}
    >
      <polygon
        fill={baseFill}
        points="10.71,40.5 36.91,40.5 30.2,52.7 4,52.7"
      />
      <polygon
        fill={baseFill}
        points="19.9,23.8 46.1,23.8 38.4,37.8 12.2,37.8"
      />
      <polygon
        fill={overprintFill}
        points="26.7,23.8 46.1,23.8 43.4,28.7 24,28.7"
      />
      <polygon
        fill={sandboxFill}
        points="33.58,11.3 59.78,11.3 52.9,23.8 26.7,23.8"
      />
    </svg>
  );
};
