(() => {
  "use strict";

  interface Video { root: string; id: string; name: string; detail: string }

  function installVideo({ root, id, name, detail }: Video) {
    const link = document.querySelector(
      `${root} a[href="https://youtu.be/${id}"]`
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
    label.textContent = `Play the ${name} demonstration`;

    const duration = document.createElement("span");
    duration.className = "video-duration";
    duration.textContent = detail;

    button.append(play, label, duration);

    const caption = document.createElement("figcaption");
    caption.textContent =
      "Playing this video connects your browser to YouTube.";

    figure.append(button, caption);
    paragraph.before(figure);

    button.addEventListener("click", () => {
      const player = document.createElement("iframe");
      player.title = `Network Doctor ${name} demonstration`;
      player.allow = "autoplay; encrypted-media; picture-in-picture; fullscreen";
      player.allowFullscreen = true;
      player.referrerPolicy = "strict-origin-when-cross-origin";
      player.src =
        `https://www.youtube-nocookie.com/embed/${id}?autoplay=1`;

      button.replaceWith(player);
      caption.textContent = "Video provided by YouTube.";
      player.focus();
    }, { once: true });
  }

  installVideo({
    root: "article.prose",
    id: "t8G7p20Nuxc",
    name: "Watch Mode",
    detail: "37 seconds",
  });

  installVideo({
    root: "#content",
    id: "dD_5fma-eNI",
    name: "Challenge Mode",
    detail: "Scripted demonstration",
  });
})();
