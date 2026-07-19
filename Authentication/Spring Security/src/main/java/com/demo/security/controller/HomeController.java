package com.demo.security.controller;

import com.demo.security.entity.User;
import com.demo.security.security.CustomUserDetails;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

import java.security.Principal;
import java.util.stream.Collectors;

/**
 * ================================================================
 * 首页控制器 — 展示 Spring Security 核心概念
 * ================================================================
 *
 * 这个 Controller 的核心教学目的是展示：
 *   ★ 三种获取当前登录用户的方式
 *   ★ Principal vs Authentication vs SecurityContextHolder
 *   ★ SecurityContext 的 ThreadLocal 机制
 *
 * 【与 Session 版 HomeController.java 的区别】
 *
 * Session 版获取用户信息：
 *   HttpSession session = request.getSession();
 *   UserSessionInfo user = (UserSessionInfo) session.getAttribute("SESSION_USER");
 *   必须通过 HttpSession 参数 → 取出 attribute → 强转类型
 *
 * Security 版获取用户信息（三种方式）：
 *   方式一：通过方法参数 Principal principal
 *   方式二：通过方法参数 Authentication authentication
 *   方式三：通过静态方法 SecurityContextHolder.getContext().getAuthentication()
 *   都不需要 HttpSession 参数！
 *
 * ================================================================
 */
@Controller
public class HomeController {

    /**
     * ★★★ 首页 — 展示当前登录用户的详细信息 ★★★
     *
     * 【三种获取当前用户的方式对比】
     *
     * 方式一：Principal（Java 标准接口）
     *   - 最轻量，只有 getName() 方法
     *   - getName() 返回的是 UserDetails.getUsername()
     *   - 与 Spring Security 解耦，可移植性最好
     *
     * 方式二：Authentication（Spring Security 接口）
     *   - 包含完整认证信息：principal + credentials + authorities
     *   - getAuthorities() 获取角色列表
     *   - isAuthenticated() 判断是否已认证
     *   - getPrincipal() 获取 UserDetails 对象
     *
     * 方式三：SecurityContextHolder（Spring Security 静态工具）
     *   - 随时随地可以调用（不需要方法参数注入）
     *   - 底层通过 ThreadLocal 实现
     *   - 在非 Controller 层（如 Service、Repository）中特别有用
     *
     * 【为什么 SecurityContextHolder 能"随时随地"获取当前用户？】
     * 答案：ThreadLocal！
     *
     * SecurityContextHolder 内部使用 ThreadLocal<SecurityContext> 存储。
     * 每个 HTTP 请求由 Tomcat 的一个线程处理，
     * 所以同一个线程内的任何代码都能通过 ThreadLocal 访问当前用户。
     *
     * 流程：
     *   ① SecurityContextPersistenceFilter（请求开始）
     *      从 HttpSession 读取 SecurityContext → 存入 SecurityContextHolder（ThreadLocal）
     *   ② Controller → Service → Repository 链中任意位置
     *      SecurityContextHolder.getContext().getAuthentication() 都能工作
     *   ③ SecurityContextPersistenceFilter（请求结束）
     *      从 SecurityContextHolder 取出 SecurityContext → 存回 HttpSession
     *      清除 ThreadLocal（防止内存泄漏 + 防止线程池复用时的数据串扰）
     *
     * 对应 Session 版：只能通过 HttpSession 参数获取，
     *   在 Service 层无法直接访问（必须从 Controller 传参下去）。
     */
    @GetMapping("/home")
    public String home(
            // ★ 方式一：通过方法参数注入 Principal
            Principal principal,

            // ★ 方式二：通过方法参数注入 Authentication
            Authentication authentication,

            // HttpSession — 仅用于展示 Session ID（教学用途）
            HttpSession session,

            Model model) {

        System.out.println("\n===== [HomeController] GET /home =====");
        System.out.println("当前 Session ID: " + session.getId());
        System.out.println("======================================\n");

        // --------------------------------------------------------
        // ★ 方式一：通过 Principal 获取当前用户
        // --------------------------------------------------------
        // Principal 是 Java SE 标准接口（java.security.Principal）
        // 不依赖于 Spring Security，任何安全框架都可以实现它。
        // Principal.getName() 返回的是 UserDetails.getUsername()（即登录时的用户名）
        //
        // 对应 Session 版：
        //   UserSessionInfo user = (UserSessionInfo) session.getAttribute("SESSION_USER");
        //   String username = user.getUsername();
        model.addAttribute("principalName", principal.getName());
        model.addAttribute("principalClass", principal.getClass().getName());

        System.out.println("方式一 - Principal:");
        System.out.println("  用户名: " + principal.getName());
        System.out.println("  实际类型: " + principal.getClass().getName());
        System.out.println("  ★ Principal 是 Authentication.getPrincipal() 的快捷方式");

        // --------------------------------------------------------
        // ★ 方式二：通过 Authentication 获取完整认证信息
        // --------------------------------------------------------
        // Authentication 是 Spring Security 的核心接口，包含：
        //   - getPrincipal() → UserDetails 对象（对应用户身份）
        //   - getCredentials() → 密码（通常已被清除）
        //   - getAuthorities() → 权限列表（角色）
        //   - isAuthenticated() → 是否已认证
        //   - getName() → 用户名（与 Principal.getName() 相同）
        //
        // 对应 Session 版：
        //   UserSessionInfo user = (UserSessionInfo) session.getAttribute("SESSION_USER");
        //   但 Authentication 比 UserSessionInfo 包含更多信息（权限、认证状态等）

        model.addAttribute("authName", authentication.getName());
        model.addAttribute("authClass", authentication.getClass().getName());
        model.addAttribute("isAuthenticated", authentication.isAuthenticated());
        model.addAttribute("authorities", authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.joining(", ")));

        // 从 Authentication 中取出 UserDetails 对象
        Object principalObj = authentication.getPrincipal();
        if (principalObj instanceof CustomUserDetails userDetails) {
            User user = userDetails.getUser();
            model.addAttribute("userId", user.getId());
            model.addAttribute("username", user.getUsername());
            model.addAttribute("email", user.getEmail());
            model.addAttribute("role", user.getRole());
            model.addAttribute("createdAt", user.getCreatedAt());
        }

        System.out.println("方式二 - Authentication:");
        System.out.println("  类型: " + authentication.getClass().getSimpleName());
        System.out.println("  用户名: " + authentication.getName());
        System.out.println("  已认证: " + authentication.isAuthenticated());
        System.out.println("  权限: " + authentication.getAuthorities());
        System.out.println("  ★ Authentication 包含了身份 + 凭证 + 权限的全部信息");

        // --------------------------------------------------------
        // ★ 方式三：通过 SecurityContextHolder 静态方法获取
        // --------------------------------------------------------
        // 这是 Spring Security 最强大的特性之一：
        // 任何地方（Controller、Service、Repository、工具类）
        // 不需要通过方法参数传递，直接调用静态方法就能获取当前用户！
        //
        // 原理：SecurityContextHolder 内部使用 ThreadLocal
        //   每个线程有自己独立的 ThreadLocal 副本，
        //   所以不同请求之间不会互相干扰。
        //
        // 对应 Session 版：无法做到！
        //   Session 版必须传递 HttpSession 参数才能获取用户信息。
        SecurityContext context = SecurityContextHolder.getContext();
        Authentication contextAuth = context.getAuthentication();

        model.addAttribute("contextAuthName", contextAuth.getName());
        model.addAttribute("contextAuthClass", contextAuth.getClass().getName());
        model.addAttribute("contextClass", context.getClass().getName());
        model.addAttribute("contextHolderStrategy", SecurityContextHolder.getContextHolderStrategy().getClass().getSimpleName());

        System.out.println("方式三 - SecurityContextHolder:");
        System.out.println("  上下文类型: " + context.getClass().getName());
        System.out.println("  认证对象: " + contextAuth.getName());
        System.out.println("  策略: " + SecurityContextHolder.getContextHolderStrategy().getClass().getSimpleName());
        System.out.println("  ★ SecurityContextHolder 使用 ThreadLocal，可在任何地方调用");

        // --------------------------------------------------------
        // Session 信息（教学用途）
        // --------------------------------------------------------
        model.addAttribute("sessionId", session.getId());
        model.addAttribute("sessionCreationTime", session.getCreationTime());
        model.addAttribute("sessionMaxInactiveInterval", session.getMaxInactiveInterval());

        System.out.println("======================================");
        System.out.println("Session 信息:");
        System.out.println("  Session ID: " + session.getId());
        System.out.println("  创建时间: " + session.getCreationTime());
        System.out.println("  最大不活动时间: " + session.getMaxInactiveInterval() + "秒");
        System.out.println("======================================\n");

        return "home";
    }
}
