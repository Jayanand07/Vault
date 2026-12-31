package com.vault.node.controller;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * Redirects {@code /app} to {@code /app/index.html} when the unified React web app is bundled into the image.
 */
@Controller
public class SpaForwardController {

    @GetMapping({"/app", "/app/"})
    public String redirectToAppIndex() {
        return "redirect:/app/index.html";
    }
}
