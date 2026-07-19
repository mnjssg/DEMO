package com.demo.security.controller;

import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * ================================================================
 * 管理员控制器 — 需要 ROLE_ADMIN 角色
 * ================================================================
 *
 * 【权限控制在哪里？】
 * SecurityConfig 中：
 *   .requestMatchers("/admin/**").hasRole("ADMIN")
 *
 * 【如果 ROLE_USER 用户访问 /admin 会发生什么？】
 *
 * 完整处理流程：
 *   ① 用户（ROLE_USER，已登录）GET /admin
 *   ② SecurityContextPersistenceFilter 从 HttpSession 恢复 SecurityContext
 *   ③ AuthorizationFilter 检查 /admin 的访问规则
 *   ④ hasRole("ADMIN") → 内部查找 "ROLE_ADMIN"
 *   ⑤ 遍历 Authentication.getAuthorities()
 *      → 找到 SimpleGrantedAuthority("ROLE_USER")
 *      → 没有 SimpleGrantedAuthority("ROLE_ADMIN")
 *   ⑥ 授权失败 → 抛出 AccessDeniedException
 *   ⑦ ExceptionTranslationFilter 捕获异常
 *   ⑧ AccessDeniedHandlerImpl 处理
 *      → request转发到 /access-denied（不是重定向！）
 *   ⑨ AuthController.accessDenied() 返回 access-denied.html
 *   ⑩ 浏览器显示 403 页面，URL 仍然是 /admin
 *
 * 【与未登录访问 /admin 的区别】
 *
 * 未登录访问 /admin：
 *   → AuthorizationFilter 发现没有 Authentication
 *   → 抛出 AuthenticationException
 *   → AuthenticationEntryPoint → 302 重定向到 /login
 *   → 浏览器 URL 变为 /login
 *
 * 已登录（ROLE_USER）访问 /admin：
 *   → AuthorizationFilter 发现 Authentication 存在但权限不足
 *   → 抛出 AccessDeniedException
 *   → AccessDeniedHandler → 转发到 /access-denied
 *   → 浏览器 URL 保持 /admin（转发，不是重定向）
 *
 * 这就是 Spring Security 相比 Session 版的重大改进！
 *
 * 对应 Session 版：无此功能。
 *   Session 版只有"登录/未登录"两种状态，
 *   无法做"已登录但权限不足"的精细判断。
 *
 * ================================================================
 */
@Controller
public class AdminController {

    /**
     * 管理员页面 — 只有 ROLE_ADMIN 能访问
     *
     * 能执行到这里说明用户已通过 SecurityFilterChain 的 hasRole("ADMIN") 检查。
     * 如果权限不足，SecurityFilterChain 中的 AuthorizationFilter 会拦截，
     * Controller 根本不会被调用。
     *
     * 这就是 Spring Security "声明式安全" 的核心：
     * 开发者在 SecurityConfig 中声明规则 → 框架在请求到达 Controller 前自动执行检查。
     * Controller 不需要写任何安全检查代码！
     */
    @GetMapping("/admin")
    public String adminPage(Authentication authentication, Model model) {

        System.out.println("\n===== [AdminController] GET /admin =====");
        System.out.println("管理员: " + authentication.getName());
        System.out.println("权限: " + authentication.getAuthorities());
        System.out.println("✅ 已通过 SecurityFilterChain 的 hasRole('ADMIN') 检查");
        System.out.println("======================================\n");

        model.addAttribute("username", authentication.getName());
        model.addAttribute("authorities", authentication.getAuthorities());

        return "admin";
    }
}
