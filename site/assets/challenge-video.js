(() => {
  "use strict";

  const link = document.querySelector(
    '#content a[href="https://youtu.be/dD_5fma-eNI"]'
  );
  if (!link) return;

  const paragraph = link.closest("p");
  if (!paragraph) return;

  const figure = document.createElement("figure");
  figure.className = "watch-video";

  const button = document.createElement("button");
  button.type = "button";

  const play = document.createElement("span");
  play.className = "play-symbol";
  play.setAttribute("aria-hidden", "true");
  play.textContent = "\u25b6";

  const label = document.createElement("span");
  label.className = "video-label";
  label.textContent = "Play the Challenge Mode demonstration";

  const duration = document.createElement("span");
  duration.className = "video-duration";
  duration.textContent = "Scripted demonstration";

  button.append(play, label, duration);

  const caption = document.createElement("figcaption");
  caption.textContent =
    "Playing this video connects your browser to YouTube.";

  figure.append(button, caption);
  paragraph.before(figure);

  button.addEventListener("click", () => {
    const player = document.createElement("iframe");
    player.title = "Network Doctor Challenge Mode demonstration";
    player.allow = "autoplay; encrypted-media; picture-in-picture; fullscreen";
    player.allowFullscreen = true;
    player.referrerPolicy = "strict-origin-when-cross-origin";
    player.src =
      "https://www.youtube-nocookie.com/embed/dD_5fma-eNI?autoplay=1";

    button.replaceWith(player);
    caption.textContent = "Video provided by YouTube.";
    player.focus();
  }, { once: true });
})();
