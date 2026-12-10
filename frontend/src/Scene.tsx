import { Canvas, useFrame } from '@react-three/fiber'
import { Float } from '@react-three/drei'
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

function Core({ phase, findings }: { phase: Phase; findings: Node[] }) {
  const group = useRef<THREE.Group>(null)
  const shell = useRef<THREE.Mesh>(null)
  const sweep = useRef<THREE.Mesh>(null)
  const speed = phase === 'scanning' ? 1.7 : 0.32

  useFrame((state, delta) => {
    if (group.current) group.current.rotation.y += delta * speed * 0.6
    if (shell.current) {
      const target = phase === 'scanning' ? 1.05 + Math.sin(state.clock.elapsedTime * 6) * 0.02 : 1
      shell.current.scale.lerp(new THREE.Vector3(target, target, target), 0.12)
    }
    if (sweep.current) {
      sweep.current.visible = phase === 'scanning'
      sweep.current.position.y = Math.sin(state.clock.elapsedTime * 2.1) * 1.15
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
    <group ref={group}>
      <mesh ref={shell}>
        <icosahedronGeometry args={[1.28, 1]} />
        <meshStandardMaterial
          color={phase === 'scanning' ? '#5b7bff' : '#3350d6'}
          wireframe
          transparent
          opacity={0.78}
        />
      </mesh>
      <mesh>
        <sphereGeometry args={[0.7, 32, 32]} />
        <meshStandardMaterial
          color="#0b1220"
          emissive={phase === 'scanning' ? '#2b4bff' : '#1b2f8f'}
          emissiveIntensity={phase === 'scanning' ? 1.6 : 0.95}
          roughness={0.25}
          metalness={0.7}
        />
      </mesh>
      <mesh scale={1.5}>
        <icosahedronGeometry args={[1.28, 0]} />
        <meshBasicMaterial color="#3b62ff" wireframe transparent opacity={0.18} />
      </mesh>
      <mesh ref={sweep} rotation={[Math.PI / 2, 0, 0]}>
        <torusGeometry args={[1.5, 0.012, 8, 96]} />
        <meshBasicMaterial color="#9db4ff" transparent opacity={0.85} />
      </mesh>
      {nodes.map((node) => (
        <mesh key={node.id} position={node.position}>
          <sphereGeometry args={[0.07, 12, 12]} />
          <meshStandardMaterial
            color={COLORS[node.severity] ?? '#94a3b8'}
            emissive={COLORS[node.severity] ?? '#94a3b8'}
            emissiveIntensity={1}
          />
        </mesh>
      ))}
    </group>
  )
}

export default function Scene({ phase, findings }: { phase: Phase; findings: Node[] }) {
  return (
    <Canvas
      dpr={[1, 1.75]}
      camera={{ position: [0, 0, 3.5], fov: 45 }}
      gl={{ antialias: true, alpha: true, powerPreference: 'low-power' }}
      style={{ pointerEvents: 'none' }}
    >
      <ambientLight intensity={0.75} />
      <pointLight position={[0, 0, 2.4]} intensity={2.2} color="#6b8bff" />
      <directionalLight position={[3, 4, 5]} intensity={1.15} />
      <Float speed={1.1} rotationIntensity={0.22} floatIntensity={0.55}>
        <Core phase={phase} findings={findings} />
      </Float>
    </Canvas>
  )
}
