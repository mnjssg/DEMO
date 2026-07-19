package com.demo.security.controller;

import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * ================================================================
 * 用户主页控制器 — 需要 ROLE_USER 角色
 * ================================================================
 *
 * 【谁控制了这个页面的访问权限？】
 * 不是这个 Controller 本身！
 * 而是 SecurityConfig 中的这行配置：
 *   .requestMatchers("/user/**").hasRole("USER")
 *
 * 当请求到达 SecurityFilterChain 时：
 *   ① AuthorizationFilter 检查 /user 的访问规则
 *   ② 调用 hasRole("USER") → 内部查找 "ROLE_USER"
 *   ③ 从 Authentication.getAuthorities() 中查找 SimpleGrantedAuthority("ROLE_USER")
 *   ④ 如果找到 → 放行到 Controller
 *   ⑤ 如果没找到 → AccessDeniedException → 302 /access-denied
 *
 * 【ROLE_ADMIN 能否访问？】
 * 可以！hasRole("USER") 匹配 ROLE_USER，
 * ROLE_ADMIN 用户如果想访问 /user，需要他的 authorities 中也包含 ROLE_USER。
 * 在本 Demo 中每个用户只有一个角色，所以 ROLE_ADMIN 用户无法访问 /user。
 * 但在实际项目中，管理员通常会有多个角色（同时拥有 ROLE_USER 和 ROLE_ADMIN）。
 *
 * 【对应 Session 版】
 * Session 版没有角色概念，没有类似的功能。
 * 所有已登录用户看到的页面完全一样。
 *
 * ================================================================
 */
@Controller
public class UserController {

    /**
     * 用户主页 — 只有 ROLE_USER 能访问
     *
     * 如果这段代码被执行，说明当前用户已经通过了 SecurityFilterChain 的授权检查。
     * 如果授权失败，请求不会到达这里——Spring Security 在 Controller 之前就拦截了。
     *
     * 这与 Session 版不同：Session 版需要开发者在每个 Controller 方法开头
     * 手动检查 Session，Security 版把安全检查提到了 Filter 层。
     */
    @GetMapping("/user")
    public String userPage(Authentication authentication, Model model) {

        System.out.println("\n===== [UserController] GET /user =====");
        System.out.println("访问用户: " + authentication.getName());
        System.out.println("权限: " + authentication.getAuthorities());
        System.out.println("✅ 已通过 SecurityFilterChain 的 hasRole('USER') 检查");
        System.out.println("======================================\n");

        model.addAttribute("username", authentication.getName());
        model.addAttribute("authorities", authentication.getAuthorities());

        return "user";
    }
}
