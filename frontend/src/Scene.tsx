import { Canvas, useFrame } from '@react-three/fiber'
import { useMemo, useRef } from 'react'
import * as THREE from 'three'

export type Phase = 'idle' | 'scanning' | 'done'
export type Node = { id: string; severity: string }

const COLORS: Record<string, string> = {
  critical: '#fb7185',
  high: '#fb923c',
  medium: '#fbbf24',
  low: '#38bdf8',
  info: '#94a3b8',
}

function prefersReducedMotion() {
  return typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches
}

function Core({ phase, findings, reduced }: { phase: Phase; findings: Node[]; reduced: boolean }) {
  const group = useRef<THREE.Group>(null)
  const shell = useRef<THREE.Mesh>(null)
  const inner = useRef<THREE.Mesh>(null)
  const outer = useRef<THREE.Mesh>(null)
  const sweep = useRef<THREE.Mesh>(null)
  const nodesRef = useRef<THREE.Group>(null)
  const born = useRef(0)
  const spin = useRef(0)

  useFrame((state, delta) => {
    const t = state.clock.elapsedTime
    if (born.current === 0) born.current = t
    const age = t - born.current
    // The scene is never still: it turns slowly, and the pointer tilts it the
    // way a hand would. Scroll pushes it back so the hero has depth on the way down.
    const speed = phase === 'scanning' ? 1.5 : 0.22
    spin.current += delta * speed
    const scroll = typeof window !== 'undefined' ? Math.min(window.scrollY / 600, 1) : 0
    const px = reduced ? 0 : state.pointer.x
    const py = reduced ? 0 : state.pointer.y

    if (group.current) {
      group.current.rotation.y = spin.current + px * 0.45
      group.current.rotation.x = THREE.MathUtils.lerp(group.current.rotation.x, -py * 0.3, 0.06)
      const lift = phase === 'scanning' ? Math.sin(t * 1.6) * 0.04 : Math.sin(t * 0.6) * 0.08
      group.current.position.y = THREE.MathUtils.lerp(group.current.position.y, lift - scroll * 0.4, 0.05)
      const s = 1 - scroll * 0.08
      group.current.scale.setScalar(THREE.MathUtils.lerp(group.current.scale.x, s, 0.05))
    }

    // Breathing: the shell swells and the core's glow pulses even when idle.
    const breath = Math.sin(t * (phase === 'scanning' ? 6 : 1.4)) * 0.5 + 0.5
    if (shell.current) {
      const target = (phase === 'scanning' ? 1.04 : 1) + breath * (phase === 'scanning' ? 0.02 : 0.012)
      shell.current.scale.lerp(new THREE.Vector3(target, target, target), 0.1)
      const material = shell.current.material as THREE.MeshStandardMaterial
      material.opacity = 0.62 + breath * 0.2
    }
    if (inner.current) {
      const material = inner.current.material as THREE.MeshStandardMaterial
      const base = phase === 'scanning' ? 1.5 : 0.85
      material.emissiveIntensity = base + breath * (phase === 'scanning' ? 0.9 : 0.45)
    }
    if (outer.current) {
      outer.current.rotation.y -= delta * 0.14
      outer.current.rotation.z += delta * 0.05
      const material = outer.current.material as THREE.MeshBasicMaterial
      material.opacity = 0.12 + breath * 0.08
    }
    if (sweep.current) {
      sweep.current.visible = phase === 'scanning'
      sweep.current.position.y = Math.sin(t * 2.1) * 1.15
      const material = sweep.current.material as THREE.MeshBasicMaterial
      material.opacity = 0.55 + Math.abs(Math.cos(t * 2.1)) * 0.4
    }

    // Findings grow in one after another, each with its own small orbit wobble.
    if (nodesRef.current) {
      const appear = phase === 'done' ? 1 : 0
      nodesRef.current.children.forEach((child, index) => {
        const delay = index * 0.09
        const grow = reduced ? appear : THREE.MathUtils.clamp((age - delay) * 2.2, 0, 1)
        const target = appear * grow
        child.scale.setScalar(THREE.MathUtils.lerp(child.scale.x, target, 0.12))
        child.position.y += Math.sin(t * 1.1 + index) * 0.0006
      })
    }
  })

  const nodes = useMemo(() => {
    const count = findings.length
    return findings.slice(0, 14).map((finding, index) => {
      const phi = Math.acos(1 - (2 * (index + 0.5)) / Math.max(count, 1))
      const theta = Math.PI * (1 + Math.sqrt(5)) * index
      const radius = 1.95
      return {
        ...finding,
        position: [
          radius * Math.sin(phi) * Math.cos(theta),
          radius * Math.cos(phi),
          radius * Math.sin(phi) * Math.sin(theta),
        ] as [number, number, number],
      }
    })
  }, [findings])

  return (
    <group ref={group} scale={0.001}>
      <mesh ref={shell}>
        <icosahedronGeometry args={[1.28, 1]} />
        <meshStandardMaterial
          color={phase === 'scanning' ? '#6b8bff' : '#3350d6'}
          wireframe
          transparent
          opacity={0.72}
        />
      </mesh>
      <mesh ref={inner}>
        <sphereGeometry args={[0.7, 32, 32]} />
        <meshStandardMaterial color="#0b1220" emissive="#2b4bff" emissiveIntensity={0.9} roughness={0.25} metalness={0.7} />
      </mesh>
      <mesh ref={outer} scale={1.5}>
        <icosahedronGeometry args={[1.28, 0]} />
        <meshBasicMaterial color="#3b62ff" wireframe transparent opacity={0.16} />
      </mesh>
      <mesh ref={sweep} rotation={[Math.PI / 2, 0, 0]}>
        <torusGeometry args={[1.5, 0.012, 8, 96]} />
        <meshBasicMaterial color="#9db4ff" transparent opacity={0.8} />
      </mesh>
      <group ref={nodesRef}>
        {nodes.map((node) => (
          <mesh key={node.id} position={node.position} scale={0.001}>
            <sphereGeometry args={[0.07, 12, 12]} />
            <meshStandardMaterial
              color={COLORS[node.severity] ?? '#94a3b8'}
              emissive={COLORS[node.severity] ?? '#94a3b8'}
              emissiveIntensity={1.2}
            />
          </mesh>
        ))}
      </group>
    </group>
  )
}

export default function Scene({ phase, findings }: { phase: Phase; findings: Node[] }) {
  const reduced = useMemo(prefersReducedMotion, [])
  const small = typeof window !== 'undefined' && window.innerWidth < 720
  return (
    <Canvas
      dpr={small ? [1, 1.5] : [1, 1.75]}
      camera={{ position: [0, 0, 3.5], fov: 45 }}
      gl={{ antialias: !small, alpha: true, powerPreference: 'low-power' }}
      style={{ pointerEvents: 'none' }}
    >
      <ambientLight intensity={0.75} />
      <pointLight position={[0, 0, 2.4]} intensity={2.2} color="#6b8bff" />
      <directionalLight position={[3, 4, 5]} intensity={1.15} />
      <Core phase={phase} findings={findings} reduced={reduced} />
    </Canvas>
  )
}
